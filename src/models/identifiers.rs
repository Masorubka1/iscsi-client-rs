//! Typed wrappers around iSCSI identifiers to prevent accidental misuse
//! of raw `u32`/`u64` values.
//!
//! RFC 7143 defines specific constraints on each identifier; these wrappers
//! enforce those constraints at construction time so that invalid values
//! cannot leak into the PDU layer.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::fmt::{self, Write};

use anyhow::bail;
use rand::RngExt;

use crate::{
    models::login::common::IsidFlags,
    sync::{AtomicU32, AtomicU64, Ordering},
};

// ── Initiator Session Identifier (ISID) ─────────────────────────────────────

/// Six-byte identifier chosen by the initiator to identify an iSCSI session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Isid([u8; 6]);

impl Isid {
    fn random_with_type(kind: IsidFlags) -> Self {
        let mut raw = [0; 6];
        rand::rng().fill(&mut raw);
        kind.apply_to(&mut raw[0]);
        Self(raw)
    }

    pub(crate) fn for_discovery() -> Self {
        Self::random_with_type(IsidFlags::TYPE_EN)
    }

    /// Generates a random RFC-compatible ISID and its lowercase hexadecimal
    /// representation.
    pub fn generate() -> (Self, String) {
        let isid = Self::random_with_type(IsidFlags::TYPE_OUI);
        let mut hex = String::with_capacity(12);
        for byte in isid.0 {
            write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
        }

        (isid, hex)
    }

    /// Creates an ISID from its six-byte wire representation.
    #[inline]
    pub const fn new(raw: [u8; 6]) -> Self {
        Self(raw)
    }

    /// Returns the six-byte wire representation.
    #[inline]
    pub const fn get(self) -> [u8; 6] {
        self.0
    }

    /// Returns a reference to the six-byte wire representation.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }
}

impl From<[u8; 6]> for Isid {
    #[inline]
    fn from(raw: [u8; 6]) -> Self {
        Self::new(raw)
    }
}

impl fmt::Display for Isid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

// ── Connection Identifier (CID) ─────────────────────────────────────────────

/// Initiator-assigned identifier for a connection within an iSCSI session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Cid(u16);

impl Cid {
    /// First connection identifier, conventionally used for session login.
    pub const ZERO: Self = Self(0);

    /// Creates a connection identifier from its wire value.
    #[inline]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the 16-bit wire value.
    #[inline]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl From<u16> for Cid {
    #[inline]
    fn from(raw: u16) -> Self {
        Self::new(raw)
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ── Target Session Identifying Handle (TSIH) ────────────────────────────────

/// Target-assigned handle identifying an established iSCSI session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Tsih(u16);

impl Tsih {
    /// No established session; used when requesting a new session.
    pub const NONE: Self = Self(0);

    /// Creates a target session handle from its wire value.
    #[inline]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the 16-bit wire value.
    #[inline]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Returns whether this value denotes no established session.
    #[inline]
    pub const fn is_none(self) -> bool {
        self.0 == Self::NONE.0
    }
}

impl From<u16> for Tsih {
    #[inline]
    fn from(raw: u16) -> Self {
        Self::new(raw)
    }
}

impl fmt::Display for Tsih {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ── Initiator Task Tag (ITT) ────────────────────────────────────────────────

/// Initiator-assigned tag that correlates a request with its responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Itt(u32);

impl Itt {
    /// Reserved wire value indicating that no initiator task is associated.
    pub const RESERVED: u32 = u32::MAX;

    /// Creates an ITT, rejecting the reserved `0xFFFF_FFFF` value.
    #[inline]
    pub fn new(raw: u32) -> anyhow::Result<Self> {
        if raw == Self::RESERVED {
            bail!("ITT 0xFFFFFFFF is reserved");
        }
        Ok(Self(raw))
    }

    #[inline]
    /// Returns the 32-bit wire value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for Itt {
    #[inline]
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl fmt::Display for Itt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08X}", self.0)
    }
}

// ── Logical Unit Number (LUN) ───────────────────────────────────────────────

/// Encoded iSCSI Logical Unit Number used to address a target logical unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Lun(u64);

impl Lun {
    /// Logical unit zero.
    pub const ZERO: Self = Self(0);

    /// Creates a LUN from its 64-bit wire representation.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the 64-bit wire representation.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for Lun {
    #[inline]
    fn from(raw: u64) -> Self {
        Self(raw)
    }
}

impl fmt::Display for Lun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LUN(0x{:016X})", self.0)
    }
}

// ── Target Task Tag (TTT) ───────────────────────────────────────────────────

/// Target-assigned tag that identifies an outstanding target transfer task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Ttt(u32);

impl Ttt {
    /// Reserved wire value indicating that no target transfer task exists.
    pub const NONE: u32 = u32::MAX;

    /// Creates a TTT, rejecting the reserved `0xFFFF_FFFF` value.
    pub fn new(raw: u32) -> anyhow::Result<Self> {
        if raw == Self::NONE {
            bail!("TTT 0xFFFFFFFF is reserved");
        }
        Ok(Self(raw))
    }

    #[inline]
    /// Returns the 32-bit wire value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for Ttt {
    #[inline]
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl fmt::Display for Ttt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08X}", self.0)
    }
}

// ── Command Sequence Number (CmdSN) ─────────────────────────────────────────

/// Command sequence number used for iSCSI command ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct CmdSn(u32);

impl CmdSn {
    /// Creates a command sequence number from its wire value.
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the 32-bit wire value.
    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for CmdSn {
    #[inline]
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl fmt::Display for CmdSn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ── Status Sequence Number (StatSN / ExpStatSN) ─────────────────────────────

/// Status sequence number used to acknowledge target responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct StatSn(u32);

impl StatSn {
    /// Creates a status sequence number from its wire value.
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the 32-bit wire value.
    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for StatSn {
    #[inline]
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl fmt::Display for StatSn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ── Atomic ITT generator ────────────────────────────────────────────────────

/// Tags a leased generator takes from its parent at a time.
#[cfg(not(iscsi_loom))]
const ITT_BLOCK: u32 = 256;
#[cfg(iscsi_loom)]
const ITT_BLOCK: u32 = 2;

/// Thread-safe generator for unique initiator task tags.
///
/// A session owns one root generator. Each connection leases blocks of tags
/// from it ([`IttGen::lease`]), so the shared counter is touched once per
/// block instead of once per command. Blocks never overlap, so tags stay
/// unique across the whole session.
#[derive(Debug, Default)]
pub struct IttGen {
    /// Root: the next tag to hand out.
    next: AtomicU32,
    lease: Option<Lease>,
}

#[derive(Debug)]
struct Lease {
    parent: std::sync::Arc<IttGen>,
    /// Current block: low word is the next tag, high word the exclusive end.
    /// Empty when they are equal.
    window: AtomicU64,
}

const fn pack(next: u32, end: u32) -> u64 {
    (end as u64) << 32 | next as u64
}

const fn unpack(window: u64) -> (u32, u32) {
    (window as u32, (window >> 32) as u32)
}

impl IttGen {
    /// Creates a generator whose first returned tag is `start`.
    #[inline]
    pub fn new(start: Itt) -> Self {
        Self {
            next: AtomicU32::new(start.get()),
            lease: None,
        }
    }

    /// Creates a generator that hands out blocks reserved from `parent`.
    pub fn lease(parent: std::sync::Arc<Self>) -> Self {
        Self {
            next: AtomicU32::new(0),
            lease: Some(Lease {
                parent,
                window: AtomicU64::new(pack(0, 0)),
            }),
        }
    }

    /// Atomically fetch the current value and advance to the next valid ITT.
    #[inline]
    pub fn fetch_inc(&self) -> Itt {
        let tag = match &self.lease {
            None => self.reserve(1),
            Some(lease) => lease.fetch_inc(),
        };
        Itt::new(tag).expect("Stored reserved ITT in generator")
    }

    /// Reserve `count` consecutive tags and return the first. A run never
    /// contains `Itt::RESERVED`; it restarts at zero instead.
    fn reserve(&self, count: u32) -> u32 {
        // Use the same CAS loop with std and Loom atomics. Loom does not expose
        // std's newer try_update API.
        let mut curr = self.next.load(Ordering::SeqCst);
        loop {
            let first = if curr > Itt::RESERVED - count {
                0
            } else {
                curr
            };
            let next = first + count;
            let next = if next == Itt::RESERVED { 0 } else { next };
            match self.next.compare_exchange_weak(
                curr,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return first,
                Err(actual) => curr = actual,
            }
        }
    }

    #[inline]
    /// Returns the current tag without incrementing the generator. For a
    /// leased generator this is the next tag of its current block.
    pub fn load(&self) -> Itt {
        let tag = match &self.lease {
            None => self.next.load(Ordering::SeqCst),
            Some(lease) => unpack(lease.window.load(Ordering::SeqCst)).0,
        };
        Itt::new(tag).expect("Failed to increase itt")
    }
}

impl Lease {
    fn fetch_inc(&self) -> u32 {
        let mut window = self.window.load(Ordering::Acquire);
        loop {
            let (next, end) = unpack(window);
            let (tag, update) = if next != end {
                (next, pack(next + 1, end))
            } else {
                let first = self.parent.reserve(ITT_BLOCK);
                (first, pack(first + 1, first + ITT_BLOCK))
            };
            // If another thread refilled first, the block just reserved is
            // simply skipped: tags are plentiful, uniqueness is what matters.
            // A strong CAS avoids wasting blocks on spurious failures.
            match self.window.compare_exchange(
                window,
                update,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return tag,
                Err(actual) => window = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Isid;

    #[test]
    fn generated_isid_matches_hex_representation() {
        let (isid, hex) = Isid::generate();
        assert_eq!(isid.as_bytes().len(), 6);
        assert_eq!(hex.len(), 12);
        assert_eq!(
            hex::decode(hex).expect("failed to decode generated ISID"),
            isid.as_bytes()
        );
    }
}
