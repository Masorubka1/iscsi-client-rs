// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! One-way cancellation for connection I/O. Only shutdown broadcasts.

use std::sync::atomic::{AtomicBool, Ordering};

use super::wait_set::WaitSet;

#[derive(Debug, Default)]
pub(super) struct Cancellation {
    stopped: AtomicBool,
    waiters: WaitSet,
}

impl Cancellation {
    pub(super) fn is_cancelled(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub(super) fn cancel(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            self.waiters.wake_all();
        }
    }

    pub(super) async fn cancelled(&self) {
        self.waiters.wait_until(|| self.is_cancelled()).await;
    }
}
