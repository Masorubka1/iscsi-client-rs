// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Keep the connection's submission guard alive through the socket write.
use super::{AtomicU32, Ordering};

#[must_use = "retain the guard until the command is sent"]
pub(crate) struct Submission<G> {
    pub(crate) cmd_sn: u32,
    guard: G,
}

impl<G> Submission<G> {
    pub(super) fn writer(&mut self) -> &mut G {
        &mut self.guard
    }

    pub(super) fn new(guard: G, next: &AtomicU32) -> Self {
        Self {
            cmd_sn: next.fetch_add(1, Ordering::SeqCst),
            guard,
        }
    }
}
