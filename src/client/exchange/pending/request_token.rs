//! A token identifies a single registration, even when its ITT is reused.
//!
//! Identity is the token's heap allocation: two tokens match only if they are
//! clones of the same `RequestToken`. A recycled token is reset in place, which
//! is safe only once the reference count proves no stale holder remains.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

// Imported from the parent so Loom tests can substitute instrumented types.
use super::{Arc, AtomicBool, Ordering};

#[derive(Clone, Debug, Default)]
pub(super) struct RequestToken(Arc<State>);

#[derive(Debug, Default)]
struct State {
    /// The command has reached the socket and may be addressed by an abort.
    sent: AtomicBool,
    /// Task management concluded the command before its response arrived.
    aborted: AtomicBool,
}

/// While a token is idle it is held only by its route and its receiver.
const IDLE_HOLDERS: usize = 2;

impl RequestToken {
    pub(super) fn mark_sent(&self) {
        self.0.sent.store(true, Ordering::Release);
    }

    pub(super) fn sent(&self) -> bool {
        self.0.sent.load(Ordering::Acquire)
    }

    /// Only the two private owners of a recycled queue remain.
    pub(super) fn reset(&self) {
        self.0.sent.store(false, Ordering::Relaxed);
    }

    pub(super) fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// After route removal only the route and receiver may hold this token.
    /// A captured TaskRef must never match a later registration, and an
    /// aborted token must never be revived.
    pub(super) fn reusable(&self) -> bool {
        Arc::strong_count(&self.0) == IDLE_HOLDERS && !self.aborted()
    }

    pub(super) fn abort(&self) {
        self.0.aborted.store(true, Ordering::Relaxed);
    }

    pub(super) fn aborted(&self) -> bool {
        self.0.aborted.load(Ordering::Relaxed)
    }
}
