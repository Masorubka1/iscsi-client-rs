//! Lock-free routing table from ITT to [`Route`].
//!
//! The table is a radix trie over the four little-endian bytes of the ITT:
//!
//! * byte 0 selects one of 256 independent [`Root`]s, so sequential tags land
//!   in different roots and rarely contend;
//! * each root holds either nothing, a single leaf, or a [`Node::Page`] that is
//!   indexed by the next byte, and so on. Pages are created only where tags
//!   collide, and byte 3 always resolves the last collision.
//!
//! Nodes are immutable. Writers build a new path copy and publish it with a
//! compare-and-swap on the root, so readers work on consistent snapshots.
//!
//! Login can reuse the exact same ITT, so each registration also gets a
//! per-root generation; together they form a [`RouteKey`].

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use anyhow::{Result, ensure};
use arc_swap::ArcSwapOption;

use super::{Itt, RequestToken, Route};

/// One child per value of an ITT byte.
const FANOUT: usize = 1 << u8::BITS;

/// Trie level 0 is the root array; pages start at level 1.
const FIRST_PAGE_LEVEL: usize = 1;

/// Index of `itt` at trie `level`, i.e. its `level`-th little-endian byte.
fn digit(itt: Itt, level: usize) -> usize {
    usize::from(itt.get().to_le_bytes()[level])
}

/// Unique identity of one registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RouteKey {
    pub(super) index: Itt,
    pub(super) generation: u64,
}

#[derive(Debug)]
pub(super) enum Node {
    Leaf(Arc<Route>),
    Page(Box<[Option<Arc<Node>>; FANOUT]>),
}

impl Node {
    fn leaf_itt(&self) -> Option<Itt> {
        match self {
            Self::Leaf(route) => Some(route.key.index),
            Self::Page(_) => None,
        }
    }

    /// Descend to the leaf for `itt`, if one is present.
    fn lookup(self: &Arc<Self>, itt: Itt) -> Option<&Arc<Self>> {
        let mut node = self;
        for level in FIRST_PAGE_LEVEL..size_of::<u32>() {
            match node.as_ref() {
                Self::Leaf(_) => break,
                Self::Page(page) => node = page[digit(itt, level)].as_ref()?,
            }
        }
        (node.leaf_itt() == Some(itt)).then_some(node)
    }

    /// Return a copy of this subtree with `leaf` inserted under `itt`.
    fn insert(
        self: &Arc<Self>,
        leaf: &Arc<Self>,
        itt: Itt,
        level: usize,
    ) -> Result<Arc<Self>> {
        let mut page = match self.as_ref() {
            // Two leaves collide here: push the existing one down a level.
            Self::Leaf(route) => {
                let existing = route.key.index;
                ensure!(existing != itt, "request already pending for itt={itt}");
                let mut page = Box::new(std::array::from_fn(|_| None));
                page[digit(existing, level)] = Some(self.clone());
                page
            },
            Self::Page(page) => page.clone(),
        };
        let slot = &mut page[digit(itt, level)];
        *slot = Some(match slot {
            Some(child) => child.insert(leaf, itt, level + 1)?,
            None => leaf.clone(),
        });
        Ok(Arc::new(Self::Page(page)))
    }

    /// Return a copy of this subtree without `itt`, or `None` if it becomes
    /// empty. A page left with a single leaf collapses into that leaf.
    ///
    /// Only called after `lookup` has found `itt` in this exact snapshot.
    fn remove(&self, itt: Itt, level: usize) -> Option<Arc<Self>> {
        let Self::Page(page) = self else { return None };
        let mut page = page.clone();
        let slot = &mut page[digit(itt, level)];
        *slot = slot.as_ref()?.remove(itt, level + 1);

        let mut children = page.iter().flatten();
        let first = children.next()?;
        let only_child = children.next().is_none();
        if only_child && matches!(first.as_ref(), Self::Leaf(_)) {
            return Some(first.clone());
        }
        Some(Arc::new(Self::Page(page)))
    }

    fn visit(&self, visit: &mut impl FnMut(RouteKey, &Route)) {
        match self {
            Self::Leaf(route) => visit(route.key, route),
            Self::Page(page) => {
                for child in page.iter().flatten() {
                    child.visit(visit);
                }
            },
        }
    }
}

#[derive(Debug, Default)]
struct Root {
    generation: AtomicU64,
    node: ArcSwapOption<Node>,
}

#[derive(Debug)]
pub(super) struct Routes {
    roots: Box<[Root]>,
    count: AtomicUsize,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            roots: (0..FANOUT).map(|_| Root::default()).collect(),
            count: AtomicUsize::new(0),
        }
    }
}

impl Routes {
    fn root(&self, itt: Itt) -> &Root {
        &self.roots[digit(itt, 0)]
    }

    /// Allocate a fresh key for a new registration of `index`.
    pub(super) fn key(&self, index: Itt) -> RouteKey {
        let generation = self.root(index).generation.fetch_add(1, Ordering::Relaxed);
        RouteKey { index, generation }
    }

    pub(super) fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Run `visit` on the route for `itt` within a snapshot of its root.
    pub(super) fn with<T>(
        &self,
        itt: Itt,
        visit: impl FnOnce(RouteKey, &Arc<Route>) -> T,
    ) -> Option<T> {
        let snapshot = self.root(itt).node.load();
        let Node::Leaf(route) = snapshot.as_ref()?.lookup(itt)?.as_ref() else {
            return None;
        };
        Some(visit(route.key, route))
    }

    /// Publish `leaf`. Fails if a route for the same ITT is already present.
    pub(super) fn insert(&self, leaf: Arc<Node>) -> Result<()> {
        let itt = leaf.leaf_itt().expect("registration requires a leaf");
        let slot = &self.root(itt).node;
        loop {
            let current = slot.load();
            let next = match current.as_ref() {
                Some(tree) => tree.insert(&leaf, itt, FIRST_PAGE_LEVEL)?,
                None => leaf.clone(),
            };
            // Count before publishing so `len` never reports a visible route
            // as drained; undo if another writer won the race.
            self.count.fetch_add(1, Ordering::AcqRel);
            let previous = slot.compare_and_swap(&current, Some(next));
            if previous.as_ref().map(Arc::as_ptr) == current.as_ref().map(Arc::as_ptr) {
                return Ok(());
            }
            self.count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Unlink the route registered under `key` and `token`, returning its leaf.
    /// A later registration that reuses the same ITT is left untouched.
    pub(super) fn remove(
        &self,
        key: RouteKey,
        token: &RequestToken,
    ) -> Option<Arc<Node>> {
        let slot = &self.root(key.index).node;
        loop {
            let current = slot.load_full()?;
            let leaf = current.lookup(key.index)?;
            let Node::Leaf(route) = leaf.as_ref() else {
                return None;
            };
            if route.key != key || !route.token.matches(token) {
                return None;
            }
            let next = current.remove(key.index, FIRST_PAGE_LEVEL);
            let previous = slot.compare_and_swap(&current, next);
            if previous.as_ref().is_some_and(|p| Arc::ptr_eq(p, &current)) {
                self.count.fetch_sub(1, Ordering::AcqRel);
                return Some(leaf.clone());
            }
        }
    }

    pub(super) fn visit(&self, mut visit: impl FnMut(RouteKey, &Route)) {
        for root in &self.roots {
            if let Some(node) = root.node.load().as_ref() {
                node.visit(&mut visit);
            }
        }
    }

    pub(super) fn clear(&self) {
        for root in &self.roots {
            if let Some(node) = root.node.swap(None) {
                let mut removed = 0;
                node.visit(&mut |_, _| removed += 1);
                self.count.fetch_sub(removed, Ordering::AcqRel);
            }
        }
    }
}
