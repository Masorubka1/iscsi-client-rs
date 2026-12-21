// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    sync::Arc,
    task::{Context, Waker},
    time::Duration,
};

use tokio::time::timeout;

use crate::client::session::admission::Admission;

#[tokio::test]
async fn reset_drains_all_submissions_and_excludes_other_resets() {
    let gate = Arc::new(Admission::default());
    let first = gate.enter().await;
    let second = gate.enter().await;
    let mut reset = Box::pin(gate.reset());
    let mut other = Box::pin(gate.reset());
    let mut next = Box::pin(gate.enter());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(reset.as_mut().poll(&mut cx).is_pending());
    drop(first);
    assert!(reset.as_mut().poll(&mut cx).is_pending());
    assert!(next.as_mut().poll(&mut cx).is_pending());
    drop(second);
    let active = reset.await;
    assert!(next.as_mut().poll(&mut cx).is_pending());
    assert!(other.as_mut().poll(&mut cx).is_pending());
    drop(active);
    drop(other.await);
    drop(next.await);
}

#[tokio::test]
async fn cancelling_reset_wakes_blocked_submissions() {
    let gate = Arc::new(Admission::default());
    let active = gate.enter().await;
    let mut reset = Box::pin(gate.reset());
    assert!(
        reset
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let cancel = async {
        tokio::task::yield_now().await;
        drop(reset);
    };
    let (permit, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(gate.enter(), cancel)
    })
    .await
    .expect("admission stayed closed");
    drop((permit, active));
    drop(gate.reset().await);
}
