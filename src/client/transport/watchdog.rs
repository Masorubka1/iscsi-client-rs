// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Per-connection I/O deadlines without a timer per operation.
//!
//! Registering a tokio timer goes through the runtime's global timer lock, so
//! arming one around every socket read and write serializes all connections.
//! Instead each socket operation publishes a deadline in an atomic, measured
//! on a coarse clock that only the watchdog advances. One watchdog task per
//! connection ticks a few times per timeout and fails the connection when an
//! armed deadline has passed.
//!
//! Failing means `shutdown(Both)` on a duplicate of the socket, which wakes a
//! blocked read or write with an error. The watchdog does the same on any
//! cancellation, so socket I/O never has to race a cancellation future.

use std::{
    io,
    net::{Shutdown, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use tokio::time::{MissedTickBehavior, interval};

use super::timeout::ClientIoError;
use crate::client::cancellation::Cancellation;

/// Watchdog ticks per timeout. A deadline fires between one and
/// `1 + 1 / TICKS_PER_TIMEOUT` timeouts after the operation started.
const TICKS_PER_TIMEOUT: u32 = 4;

/// A disarmed deadline.
const IDLE: u64 = 0;

#[derive(Debug, Clone, Copy)]
pub(in crate::client) enum Side {
    Read,
    Write,
}

#[derive(Debug)]
pub(in crate::client) struct IoWatch {
    cancel: Arc<Cancellation>,
    period: Duration,
    /// Coarse clock in ticks; advanced only by the watchdog.
    clock: AtomicU64,
    /// Deadline of the in-flight read, in ticks, or `IDLE`. Single reader.
    read: AtomicU64,
    /// Deadline of the in-flight write. Writes are serialized by the socket
    /// lock, so one slot suffices.
    write: AtomicU64,
    /// The watchdog failed the connection because a deadline passed.
    expired: AtomicBool,
}

impl Default for IoWatch {
    /// A watch whose deadlines never fire unless a watchdog is started.
    fn default() -> Self {
        Self::new(Duration::MAX, Arc::default())
    }
}

impl IoWatch {
    pub(in crate::client) fn new(timeout: Duration, cancel: Arc<Cancellation>) -> Self {
        Self {
            cancel,
            period: (timeout / TICKS_PER_TIMEOUT).max(Duration::from_millis(1)),
            clock: AtomicU64::new(0),
            read: AtomicU64::new(IDLE),
            write: AtomicU64::new(IDLE),
            expired: AtomicBool::new(false),
        }
    }

    fn deadline(&self, side: Side) -> &AtomicU64 {
        match side {
            Side::Read => &self.read,
            Side::Write => &self.write,
        }
    }

    /// Run one socket operation under the connection's I/O deadline.
    pub(in crate::client) async fn guard<T>(
        &self,
        label: &'static str,
        side: Side,
        io: impl Future<Output = io::Result<T>>,
    ) -> Result<T> {
        if self.cancel.is_cancelled() {
            return Err(self.failure(label));
        }
        let _armed = Armed::new(self, side);
        io.await.map_err(|error| {
            if self.cancel.is_cancelled() {
                self.failure(label)
            } else {
                error.into()
            }
        })
    }

    fn failure(&self, label: &'static str) -> anyhow::Error {
        if self.expired.load(Ordering::Acquire) {
            ClientIoError::Timeout { label }.into()
        } else {
            ClientIoError::Cancelled { label }.into()
        }
    }

    fn overdue(&self, now: u64) -> bool {
        [Side::Read, Side::Write].into_iter().any(|side| {
            let deadline = self.deadline(side).load(Ordering::Relaxed);
            deadline != IDLE && now >= deadline
        })
    }

    /// Tick until a deadline passes or the connection is cancelled, then shut
    /// the socket down so blocked I/O returns.
    pub(in crate::client) async fn run(self: Arc<Self>, socket: TcpStream) {
        let mut ticks = interval(self.period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticks.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = ticks.tick() => {},
            }
            let now = self.clock.fetch_add(1, Ordering::Relaxed) + 1;
            if self.overdue(now) {
                self.expired.store(true, Ordering::Release);
                self.cancel.cancel();
                break;
            }
        }
        let _ = socket.shutdown(Shutdown::Both);
    }
}

/// Publishes a deadline for the duration of one operation, including when its
/// future is dropped midway.
struct Armed<'a>(&'a AtomicU64);

impl<'a> Armed<'a> {
    fn new(watch: &'a IoWatch, side: Side) -> Self {
        // +1 so that at least a full timeout elapses before the deadline,
        // whatever the phase of the current tick.
        let deadline =
            watch.clock.load(Ordering::Relaxed) + u64::from(TICKS_PER_TIMEOUT) + 1;
        let slot = watch.deadline(side);
        slot.store(deadline, Ordering::Relaxed);
        Self(slot)
    }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        self.0.store(IDLE, Ordering::Relaxed);
    }
}
