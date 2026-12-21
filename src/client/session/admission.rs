// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! A reset closes admission before waiting for submissions across all CIDs.
//! Data-Out and response processing never enter this gate.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::client::wait_set::WaitSet;

/// Top bit of the state word: a reset holds (or is acquiring) the gate.
/// The remaining bits count active submission permits.
const RESET: usize = 1 << (usize::BITS - 1);

/// Most permits that fit beside the RESET bit.
const MAX_PERMITS: usize = RESET - 1;

/// Session-wide gate between command submission and LOGICAL UNIT RESET.
///
/// Many submitters may hold a [`Permit`] at once. A [`Reset`] first closes
/// the gate to new permits, then waits for the existing ones to drain.
#[derive(Debug, Default)]
pub(in crate::client) struct Admission {
    state: AtomicUsize,
    changed: WaitSet,
}

/// Held while a command is being submitted; released on drop.
#[must_use]
pub(in crate::client) struct Permit<'a>(&'a Admission);

/// Exclusive hold on the gate; reopens admission on drop.
#[must_use]
pub(in crate::client) struct Reset<'a>(&'a Admission);

impl Admission {
    /// Wait until no reset is active, then take a permit.
    pub(in crate::client) async fn enter(&self) -> Permit<'_> {
        loop {
            if self
                .state
                .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                    (state < MAX_PERMITS).then(|| state + 1)
                })
                .is_ok()
            {
                return Permit(self);
            }
            self.changed
                .wait_until(|| self.state.load(Ordering::Acquire) < MAX_PERMITS)
                .await;
        }
    }

    /// Close the gate, then wait for every outstanding permit to drop.
    pub(in crate::client) async fn reset(&self) -> Reset<'_> {
        // Phase 1: win the RESET bit (only one reset at a time).
        while self.state.fetch_or(RESET, Ordering::AcqRel) & RESET != 0 {
            self.changed
                .wait_until(|| self.state.load(Ordering::Acquire) & RESET == 0)
                .await;
        }
        // Construct before waiting so cancelling the reset reopens admission.
        let guard = Reset(self);
        // Phase 2: wait until RESET is the only bit left, i.e. zero permits.
        self.changed
            .wait_until(|| self.state.load(Ordering::Acquire) == RESET)
            .await;
        guard
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        // The last permit leaving under a pending reset wakes it.
        if self.0.state.fetch_sub(1, Ordering::AcqRel) == RESET + 1 {
            self.0.changed.wake_all();
        }
    }
}

impl Drop for Reset<'_> {
    fn drop(&mut self) {
        self.0.state.fetch_and(!RESET, Ordering::Release);
        self.0.changed.wake_all();
    }
}
