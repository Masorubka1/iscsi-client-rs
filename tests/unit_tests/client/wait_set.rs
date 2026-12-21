// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Waker},
    time::Duration,
};

use tokio::time::timeout;

use crate::client::wait_set::WaitSet;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_all_reaches_waiters_across_segments() {
    // More waiters than one segment holds, so the chain must grow.
    const WAITERS: usize = 200;
    let set = Arc::new(WaitSet::default());
    let ready = Arc::new(AtomicBool::new(false));
    let parked = Arc::new(AtomicUsize::new(0));
    let tasks: Vec<_> = (0..WAITERS)
        .map(|_| {
            let (set, ready, parked) = (set.clone(), ready.clone(), parked.clone());
            tokio::spawn(async move {
                parked.fetch_add(1, Ordering::SeqCst);
                set.wait_until(|| ready.load(Ordering::SeqCst)).await;
            })
        })
        .collect();
    while parked.load(Ordering::SeqCst) < WAITERS {
        tokio::task::yield_now().await;
    }
    ready.store(true, Ordering::SeqCst);
    set.wake_all();
    for task in tasks {
        timeout(Duration::from_secs(5), task)
            .await
            .expect("waiter woken")
            .expect("waiter task");
    }
}

#[test]
fn dropped_waiters_release_their_slots() {
    let set = WaitSet::default();
    let mut cx = Context::from_waker(Waker::noop());
    // Park and drop far more waiters than one segment holds; slots are reused
    // so the chain never needs to grow past what is live at once.
    for _ in 0..1000 {
        let mut waiting = std::pin::pin!(set.wait_until(|| false));
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
    }
    let live: Vec<_> = (0..64)
        .map(|_| {
            let mut waiting = Box::pin(set.wait_until(|| false));
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            waiting
        })
        .collect();
    drop(live);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_wake_is_never_lost() {
    for _ in 0..2000 {
        let set = Arc::new(WaitSet::default());
        let ready = Arc::new(AtomicBool::new(false));
        let waiter = {
            let (set, ready) = (set.clone(), ready.clone());
            tokio::spawn(async move {
                set.wait_until(|| ready.load(Ordering::Relaxed)).await;
            })
        };
        ready.store(true, Ordering::Relaxed);
        set.wake_all();
        timeout(Duration::from_secs(5), waiter)
            .await
            .expect("lost wakeup")
            .expect("waiter task");
    }
}
