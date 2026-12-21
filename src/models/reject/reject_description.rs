//! This module defines the reason codes for iSCSI Reject PDUs.
//! It includes the `RejectReason` enum and a zero-copy wrapper for it.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

crate::models::wire::wire_code! {
    /// iSCSI Reject Reason codes (RFC 7143 §11.17.1)
    #[repr(u8)]
    #[derive(Debug, Default, PartialEq, Eq)]
    pub enum RejectReason {
        /// 0x01 — Reserved (MUST NOT be used)
        #[default]
        Reserved = 0x01,
        /// 0x02 — Data (payload) digest error; original PDU may be resent
        DataDigestError = 0x02,
        /// 0x03 — SNACK Reject; original PDU may be resent
        SnackReject = 0x03,
        /// 0x04 — Protocol Error (e.g. SNACK Request for an already-acked status);
        /// cannot be resent
        ProtocolError = 0x04,
        /// 0x05 — Command not supported; cannot be resent
        CommandNotSupported = 0x05,
        /// 0x06 — Immediate command reject (too many immediate commands); original
        /// PDU may be resent
        ImmediateCmdReject = 0x06,
        /// 0x07 — Task in progress; cannot be resent
        TaskInProgress = 0x07,
        /// 0x08 — Invalid data ack; cannot be resent
        InvalidDataAck = 0x08,
        /// 0x09 — Invalid PDU field (e.g. bad ITT, invalid SNACK numbers); cannot
        /// be resent
        InvalidPduField = 0x09,
        /// 0x0A — Long op reject (out of resources generating TargetTransferTag);
        /// original PDU may be resent
        LongOpReject = 0x0A,
        /// 0x0B — Deprecated (“Negotiation Reset”); MUST NOT be used
        DeprecatedNegotiReset = 0x0B,
        /// 0x0C — Waiting for Logout; cannot be resent
        WaitingForLogout = 0x0C,
        /// Any other value — unassigned/reserved or vendor-specific
        Other(u8),
    }
}

impl RejectReason {
    /// Creates a `RejectReason` from a raw 8-bit value.
    #[inline]
    pub fn from_u8(b: u8) -> Self {
        Self::known(b).unwrap_or(Self::Other(b))
    }

    /// Returns the reason code as a `u8`.
    #[inline]
    pub fn as_u8(&self) -> u8 {
        self.wire_byte()
    }
}

impl From<&RejectReason> for u8 {
    #[inline]
    fn from(r: &RejectReason) -> u8 {
        r.as_u8()
    }
}
impl From<RejectReason> for u8 {
    #[inline]
    fn from(r: RejectReason) -> u8 {
        r.as_u8()
    }
}

/// A zero-copy wrapper for the iSCSI Reject Reason code.
#[repr(transparent)]
#[derive(Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct RawRejectReason(u8);

impl RawRejectReason {
    /// Returns the raw 8-bit value of the reason code.
    #[inline]
    pub const fn raw(&self) -> u8 {
        self.0
    }

    /// Creates a new `RawRejectReason` from a raw 8-bit value.
    #[inline]
    pub const fn from_raw(v: u8) -> Self {
        Self(v)
    }

    /// Decodes the raw value into a `RejectReason` enum.
    #[inline]
    pub fn decode(self) -> RejectReason {
        RejectReason::from_u8(self.0)
    }

    /// Encodes a `RejectReason` enum into the raw value.
    #[inline]
    pub fn encode(&mut self, r: RejectReason) {
        self.0 = r.as_u8();
    }
}

impl From<RawRejectReason> for RejectReason {
    #[inline]
    fn from(w: RawRejectReason) -> Self {
        w.decode()
    }
}
impl From<RejectReason> for RawRejectReason {
    #[inline]
    fn from(r: RejectReason) -> Self {
        Self(r.as_u8())
    }
}
impl From<&RejectReason> for RawRejectReason {
    #[inline]
    fn from(r: &RejectReason) -> Self {
        Self(r.as_u8())
    }
}
