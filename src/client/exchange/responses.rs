// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! One TCP reader produces replies, one exchange consumes them. Each side
//! has one waiter. Register before retrying to cover a concurrent wakeup.

use std::{
    future::poll_fn,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
};

use atomic_waker::AtomicWaker;
use crossbeam_queue::ArrayQueue;

use super::RawPdu;

#[derive(Debug)]
struct Queue {
    replies: ArrayQueue<RawPdu>,
    closed: AtomicBool,
    readable: AtomicWaker,
    writable: AtomicWaker,
}

#[derive(Debug)]
pub(super) struct Sender(Arc<Queue>);

#[derive(Debug)]
pub(super) struct Receiver(Arc<Queue>);

pub(super) fn channel(capacity: usize) -> (Sender, Receiver) {
    let queue = Arc::new(Queue {
        replies: ArrayQueue::new(capacity),
        closed: AtomicBool::new(false),
        readable: AtomicWaker::new(),
        writable: AtomicWaker::new(),
    });
    (Sender(queue.clone()), Receiver(queue))
}

pub(super) enum TrySendError {
    Closed,
    Full(RawPdu),
}

impl Sender {
    pub(super) fn try_send(&self, pdu: RawPdu) -> Result<(), TrySendError> {
        if self.0.closed.load(Ordering::Acquire) {
            return Err(TrySendError::Closed);
        }
        self.0.replies.push(pdu).map_err(TrySendError::Full)?;
        self.0.readable.wake();
        Ok(())
    }

    pub(super) async fn send(&self, pdu: RawPdu) -> Result<(), ()> {
        let mut pending = Some(pdu);
        poll_fn(|cx| {
            self.0.writable.register(cx.waker());
            match self.try_send(pending.take().expect("pending reply")) {
                Err(TrySendError::Full(pdu)) => {
                    pending = Some(pdu);
                    Poll::Pending
                },
                result => {
                    self.0.writable.take();
                    Poll::Ready(result.map_err(|_| ()))
                },
            }
        })
        .await
    }
}

impl Receiver {
    pub(super) fn is_empty(&self) -> bool {
        self.0.replies.is_empty()
    }

    pub(super) async fn recv(&mut self) -> Option<RawPdu> {
        let queue = &self.0;
        poll_fn(|cx| {
            if let Some(pdu) = queue.replies.pop() {
                queue.writable.wake();
                return Poll::Ready(Some(pdu));
            }
            queue.readable.register(cx.waker());
            // Observe closure before the final pop so queued status wins.
            let closed = queue.closed.load(Ordering::Acquire);
            if let Some(pdu) = queue.replies.pop() {
                queue.readable.take();
                queue.writable.wake();
                Poll::Ready(Some(pdu))
            } else if closed {
                queue.readable.take();
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Release);
        self.0.readable.wake();
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Release);
        self.0.writable.wake();
    }
}
