// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Lock-free replacement for `tokio::sync::Notify::notify_waiters`.
//!
//! Waiters claim a slot in a chain of fixed-size segments by setting a bit in
//! the segment's occupancy word, park their waker in that slot, and release
//! the slot on drop. `wake_all` scans the occupied bits and wakes every slot.
//! Segments are appended with a CAS race and never freed, so the chain grows
//! to the peak number of concurrent waiters and no operation ever blocks.

use std::{
    fmt,
    future::poll_fn,
    sync::atomic::{AtomicU64, Ordering, fence},
    task::Poll,
};

use atomic_waker::AtomicWaker;
use once_cell::race::OnceBox;

const SLOTS: usize = u64::BITS as usize;

struct Segment {
    /// Bit `i` is set while slot `i` is owned by a [`Waiter`].
    occupied: AtomicU64,
    wakers: [AtomicWaker; SLOTS],
    next: OnceBox<Segment>,
}

impl Default for Segment {
    fn default() -> Self {
        Self {
            occupied: AtomicU64::new(0),
            wakers: std::array::from_fn(|_| AtomicWaker::new()),
            next: OnceBox::new(),
        }
    }
}

impl Segment {
    fn claim(&self) -> Option<usize> {
        let mut occupied = self.occupied.load(Ordering::Relaxed);
        loop {
            let free = occupied.trailing_ones() as usize;
            if free == SLOTS {
                return None;
            }
            match self.occupied.compare_exchange_weak(
                occupied,
                occupied | 1 << free,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(free),
                Err(current) => occupied = current,
            }
        }
    }
}

/// One claimed slot; frees it on drop.
struct Waiter<'a> {
    segment: &'a Segment,
    index: usize,
}

impl Waiter<'_> {
    fn waker(&self) -> &AtomicWaker {
        &self.segment.wakers[self.index]
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        drop(self.waker().take());
        self.segment
            .occupied
            .fetch_and(!(1 << self.index), Ordering::Release);
    }
}

#[derive(Default)]
pub(crate) struct WaitSet {
    head: Segment,
}

impl fmt::Debug for WaitSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaitSet").finish_non_exhaustive()
    }
}

impl WaitSet {
    fn claim(&self) -> Waiter<'_> {
        let mut segment = &self.head;
        loop {
            if let Some(index) = segment.claim() {
                return Waiter { segment, index };
            }
            segment = segment.next.get_or_init(Box::default);
        }
    }

    /// Wait until `ready` returns true. `ready` is re-evaluated after every
    /// [`wake_all`](Self::wake_all) issued after the condition changed.
    pub(crate) async fn wait_until(&self, mut ready: impl FnMut() -> bool) {
        if ready() {
            return;
        }
        let waiter = self.claim();
        poll_fn(|cx| {
            waiter.waker().register(cx.waker());
            // Pairs with the fence in `wake_all`: either the waker sees our
            // occupied bit, or we see the state it published before waking.
            fence(Ordering::SeqCst);
            if ready() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    /// Wake every current waiter. Call after publishing the state change.
    pub(crate) fn wake_all(&self) {
        fence(Ordering::SeqCst);
        let mut segment = Some(&self.head);
        while let Some(current) = segment {
            let mut occupied = current.occupied.load(Ordering::Relaxed);
            while occupied != 0 {
                current.wakers[occupied.trailing_zeros() as usize].wake();
                occupied &= occupied - 1;
            }
            segment = current.next.get();
        }
    }
}
