// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev
// Layouts adapted from Microsoft OpenVMM (MIT, see LICENSE-OpenVMM).

use anyhow::{Result, bail};
use zerocopy::byteorder::big_endian::{U16, U32};

/// Common VPD page codes (subset).
/// VPD (Vital Product Data) page codes for SCSI INQUIRY command
///
/// These page codes are used to request specific types of device information
/// beyond the standard INQUIRY data. Each page provides different details
/// about the SCSI device capabilities and characteristics.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VpdPage {
    /// List of supported VPD pages (0x00)
    SupportedPages = 0x00,
    /// Unit serial number page (0x80)
    UnitSerial = 0x80,
    /// Device identification page (0x83) - provides unique device identifiers
    DeviceId = 0x83,
    /// Extended inquiry data page (0x86)
    ExtendedInquiry = 0x86,
    /// Block limits page (0xB0) - SBC command set specific
    BlockLimits = 0xB0,
    /// Block device characteristics page (0xB1) - SBC command set specific
    BlockDeviceCharacteristics = 0xB1,
    /// Logical block provisioning page (0xB2) - SBC command set specific
    LbProvisioning = 0xB2,
}

impl From<VpdPage> for u8 {
    #[inline]
    fn from(p: VpdPage) -> u8 {
        p as u8
    }
}

impl TryFrom<u8> for VpdPage {
    type Error = anyhow::Error;

    #[inline]
    fn try_from(v: u8) -> Result<Self> {
        use VpdPage::*;
        Ok(match v {
            0x00 => SupportedPages,
            0x80 => UnitSerial,
            0x83 => DeviceId,
            0x86 => ExtendedInquiry,
            0xB0 => BlockLimits,
            0xB1 => BlockDeviceCharacteristics,
            0xB2 => LbProvisioning,
            _ => bail!("invalid vpd page: {v}"),
        })
    }
}


command!(Inquiry,6,0x12,{ flags:u8, page_code:u8, allocation_length:U16 });

impl Inquiry {
    pub fn standard(allocation_length: u16) -> Self {
        Self {
            operation_code: Self::OPCODE,
            flags: 0,
            page_code: 0,
            allocation_length: allocation_length.into(),
            control: 0,
        }
    }

    pub fn vpd(page: VpdPage, allocation_length: u16) -> Self {
        Self {
            flags: 1,
            page_code: page.into(),
            ..Self::standard(allocation_length)
        }
    }
}

/// Common SELECT REPORT values (byte 2).
pub mod select_report {
    /// All logical unit addresses.
    pub const ALL: u8 = 0x00;
    /// Well known logical unit addresses.
    pub const WELL_KNOWN: u8 = 0x01;
    /// All logical unit addresses (excluding well known) — commonly used.
    pub const ALL_MAPPED: u8 = 0x02;
}


command!(ReportLuns,12,0xa0,{
    reserved:u8, select:u8, reserved2:[u8;3], allocation_length:U32, reserved3:u8,
});

impl ReportLuns {
    pub fn new(allocation_length: u32) -> Self {
        Self {
            operation_code: Self::OPCODE,
            reserved: 0,
            select: select_report::ALL,
            reserved2: [0; 3],
            allocation_length: allocation_length.into(),
            reserved3: 0,
            control: 0,
        }
    }

    pub fn select(mut self, select: u8) -> Self {
        self.select = select;
        self
    }
}
