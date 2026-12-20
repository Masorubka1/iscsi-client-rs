// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Best-effort reuse. Each operation scans a fixed number of slots and
//! skips concurrent owners, including ones suspended mid-operation.

#[cfg(not(iscsi_loom))]
use std::cell::UnsafeCell;

#[cfg(iscsi_loom)]
use loom::cell::UnsafeCell;

use crate::sync::{AtomicU32, Ordering};

const EMPTY: u32 = 0;
const BUSY: u32 = u32::MAX;

struct Slot<T> {
    key: AtomicU32,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: only the successful claimant accesses the value, and only by
// moving ownership. Release publishes each change to the next Acquire.
unsafe impl<T: Send> Sync for Slot<T> {}

impl<T> Slot<T> {
    fn exchange(&self, from: u32, to: u32, value: &mut Option<T>) -> bool {
        if self.key.load(Ordering::Relaxed) != from
            || self
                .key
                .compare_exchange(from, BUSY, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        // SAFETY: BUSY excludes every other claimant. No references escape
        // and no destructor runs until after the slot is published.
        #[cfg(iscsi_loom)]
        self.value.with_mut(|ptr| unsafe { ptr.swap(value) });
        #[cfg(not(iscsi_loom))]
        unsafe {
            self.value.get().swap(value)
        };
        self.key.store(to, Ordering::Release);
        true
    }
}

pub(super) struct RecyclePool<T, const N: usize = 32>([Slot<T>; N]);

impl<T, const N: usize> std::fmt::Debug for RecyclePool<T, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecyclePool")
            .field("capacity", &N)
            .finish_non_exhaustive()
    }
}

impl<T, const N: usize> Default for RecyclePool<T, N> {
    fn default() -> Self {
        Self(std::array::from_fn(|_| Slot {
            key: AtomicU32::new(EMPTY),
            value: UnsafeCell::new(None),
        }))
    }
}

impl<T, const N: usize> RecyclePool<T, N> {
    pub(super) fn take(&self, key: u32) -> Option<T> {
        assert!(key != EMPTY && key != BUSY);
        let mut value = None;
        for slot in &self.0 {
            if slot.exchange(key, EMPTY, &mut value) {
                break;
            }
        }
        value
    }

    pub(super) fn put(&self, key: u32, item: T) {
        assert!(key != EMPTY && key != BUSY);
        let mut value = Some(item);
        for slot in &self.0 {
            if slot.exchange(EMPTY, key, &mut value) {
                return;
            }
        }
        // A new frame size can displace an old one even when full.
        for slot in &self.0 {
            let old = slot.key.load(Ordering::Relaxed);
            if old != BUSY && old != key && slot.exchange(old, key, &mut value) {
                break;
            }
        }
    }
}
