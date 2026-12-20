// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! A token identifies a single registration, even when its ITT is reused.

use super::{Arc, AtomicBool, Ordering};

#[derive(Clone, Debug, Default)]
pub(super) struct RequestToken(Arc<AtomicBool>);

impl RequestToken {
    pub(super) fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// After route removal only the route and receiver may hold this token.
    /// A captured TaskRef must never match a later registration.
    pub(super) fn reusable(&self) -> bool {
        Arc::strong_count(&self.0) == 2 && !self.aborted()
    }

    pub(super) fn abort(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub(super) fn aborted(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}
