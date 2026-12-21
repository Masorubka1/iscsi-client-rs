//! This module defines common structures and enums for iSCSI Command PDUs.
//! It includes flags, task attributes, response codes, and SCSI status codes.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::fmt;

use anyhow::bail;
use thiserror::Error;

use crate::models::common::PduFlags;

bitflags::bitflags! {
    #[derive(Default, Clone, PartialEq)]
    /// iSCSI SCSI Command PDU flags
    pub struct ScsiCommandRequestFlags: u8 {
        const FINAL     = PduFlags::FINAL.bits();
        const READ      = 0x40;
        const WRITE     = 0x20;
        /// lowest 3 bits represent the TaskAttribute
        const ATTR_MASK = 0b0000_0111;
    }
}

impl TryFrom<u8> for ScsiCommandRequestFlags {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        ScsiCommandRequestFlags::from_bits(value)
            .ok_or_else(|| anyhow::anyhow!("invalid ScsiCommandFlags: {:#08b}", value))
    }
}

impl fmt::Debug for ScsiCommandRequestFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ScsiCommandRequestFlags as F;

        write!(f, "ScsiCommandRequestFlags(")?;

        let mut sep = "";
        if self.contains(F::FINAL) {
            write!(f, "FINAL")?;
            sep = "|";
        }
        if self.contains(F::READ) {
            write!(f, "{sep}READ")?;
            sep = "|";
        }
        if self.contains(F::WRITE) {
            write!(f, "{sep}WRITE")?;
            sep = "|";
        }

        let attr_bits = self.bits() & F::ATTR_MASK.bits();
        let attr = TaskAttribute::from(attr_bits);
        write!(f, "{sep}ATTR={attr:?}({attr_bits:#04x})")?;

        write!(f, ")")
    }
}

crate::models::wire::wire_code! {
    /// SCSI Task Attributes for command ordering and queuing
    ///
    /// Defines how SCSI commands should be queued and executed relative to other
    /// commands. These attributes control the ordering behavior of commands in the
    /// target's command queue.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum TaskAttribute {
        /// Untagged command (0) - legacy simple queuing
        Untagged = 0,
        /// Simple task attribute (1) - commands may be reordered for optimization
        Simple = 1,
        /// Ordered task attribute (2) - commands must execute in order
        Ordered = 2,
        /// Head of queue task attribute (3) - command should execute immediately
        HeadOfQueue = 3,
        /// Auto Contingent Allegiance (4) - special error recovery attribute
        ACA = 4,
        /// Reserved attribute values (5-7) - future use
        Reserved(u8),
    }
}

impl From<u8> for TaskAttribute {
    fn from(value: u8) -> Self {
        Self::known(value).unwrap_or(Self::Reserved(value))
    }
}

impl From<TaskAttribute> for u8 {
    fn from(value: TaskAttribute) -> Self {
        value.wire_byte() & ScsiCommandRequestFlags::ATTR_MASK.bits()
    }
}

bitflags::bitflags! {
    #[derive(Debug, Default, Clone, PartialEq)]
    /// iSCSI SCSI Command PDU flags
    pub struct ScsiCommandResponseFlags: u8 {
        const FINAL     = PduFlags::FINAL.bits();
        /// Bidir Read Residual Overflow (o)
        const O_SMALL = 0b0001_0000;
        /// Bidir Read Residual Underflow (u)
        const U_SMALL = 0b0000_1000;
        /// Residual Overflow (O)
        const O_BIG = 0b0000_0100;
        /// Residual Underflow (U)
        const U_BIG = 0b0000_0010;
    }
}

impl TryFrom<u8> for ScsiCommandResponseFlags {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        let tmp = ScsiCommandResponseFlags::from_bits(value)
            .ok_or_else(|| anyhow::anyhow!("invalid ScsiCommandFlags: {:#08b}", value))?;

        if (tmp.contains(ScsiCommandResponseFlags::U_BIG)
            && tmp.contains(ScsiCommandResponseFlags::O_BIG))
            || (tmp.contains(ScsiCommandResponseFlags::U_SMALL)
                && tmp.contains(ScsiCommandResponseFlags::O_SMALL))
        {
            bail!("Protocol error cause U && O both presented")
        }

        Ok(tmp)
    }
}

crate::models::wire::wire_code! {
    /// The 1-byte “Response” field in a SCSI Response PDU (RFC 7143 § 11.4.3)
    #[repr(u8)]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ResponseCode {
        /// 0x00 – Command Completed at Target
        CommandCompleted = 0x00,
        /// 0x01 – Target Failure
        TargetFailure = 0x01,
        /// 0x80–0xFF – Vendor‐specific
        VendorSpecific(u8),
        /// 0x02–0x7F – reserved by the spec
        Reserved(u8),
    }
}

/// Error type for invalid iSCSI response codes
///
/// Returned when attempting to parse an invalid or unrecognized response code
/// from an iSCSI SCSI Command Response PDU.
#[derive(Debug, Error)]
#[error("invalid response code: 0x{0:02x}")]
pub struct UnknownResponseCode(pub u8);

impl From<&ResponseCode> for u8 {
    fn from(value: &ResponseCode) -> Self {
        value.wire_byte()
    }
}

impl ResponseCode {
    const VENDOR_SPECIFIC: core::ops::RangeInclusive<u8> = 0x80..=u8::MAX;
}

impl TryFrom<u8> for ResponseCode {
    type Error = UnknownResponseCode;

    fn try_from(b: u8) -> Result<Self, Self::Error> {
        if let Some(code) = Self::known(b) {
            Ok(code)
        } else if Self::VENDOR_SPECIFIC.contains(&b) {
            Ok(Self::VendorSpecific(b))
        } else {
            Ok(Self::Reserved(b))
        }
    }
}

crate::models::wire::wire_code! {
    /// SCSI status codes returned in iSCSI SCSI Command Response PDU
    ///
    /// The 1-byte "Status" field as defined in RFC 7143 § 11.4.2.
    /// Only valid when ResponseCode == CommandCompleted.
    /// These status codes indicate the result of SCSI command execution.
    #[repr(u8)]
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub enum ScsiStatus {
        /// Command completed successfully (0x00)
        #[default]
        Good = 0x00,
        /// Check condition - sense data available (0x02)
        CheckCondition = 0x02,
        /// Target busy - retry later (0x08)
        Busy = 0x08,
        /// Reservation conflict (0x18)
        ReservationConflict = 0x18,
        /// Task set full - target queue full (0x28)
        TaskSetFull = 0x28,
        /// Auto Contingent Allegiance active (0x30)
        AcaActive = 0x30,
        /// Task aborted (0x40)
        TaskAborted = 0x40,
        /// Any other status codes defined in SAM-x or reserved
        Other(u8),
    }
}

/// Error type for invalid SCSI status codes
///
/// Returned when attempting to parse an invalid or unrecognized SCSI status
/// code from an iSCSI SCSI Command Response PDU.
#[derive(Debug, Error)]
#[error("invalid SCSI status: 0x{0:02x}")]
pub struct UnknownScsiStatus(pub u8);

impl From<&ScsiStatus> for u8 {
    fn from(value: &ScsiStatus) -> Self {
        value.wire_byte()
    }
}

impl TryFrom<u8> for ScsiStatus {
    type Error = UnknownScsiStatus;

    fn try_from(b: u8) -> Result<Self, Self::Error> {
        Ok(Self::known(b).unwrap_or(Self::Other(b)))
    }
}
