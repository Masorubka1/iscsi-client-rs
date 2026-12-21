//! This module defines the structures for SCSI Sense Data.
//! It provides a parser for sense data and a function to convert ASC/ASCQ codes
//! to strings.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use core::fmt;

use anyhow::{Context, Result, anyhow};

use crate::models::data::Entry;

/// The minimum length of a fixed-format sense data structure.
pub const FIXED_MIN_LEN: usize = 18;

#[derive(Clone, Copy)]
#[repr(u8)]
enum SenseFormat {
    CurrentFixed = 0x70,
    DeferredFixed = 0x71,
    CurrentDescriptor = 0x72,
    DeferredDescriptor = 0x73,
}

bitflags::bitflags! {
    struct SenseResponseFlags: u8 {
        const VALID = 1 << 7;
        const CODE = !Self::VALID.bits();
    }
}

impl SenseFormat {
    fn decode(byte: u8) -> Option<Self> {
        [
            Self::CurrentFixed,
            Self::DeferredFixed,
            Self::CurrentDescriptor,
            Self::DeferredDescriptor,
        ]
        .into_iter()
        .find(|format| *format as u8 == byte & SenseResponseFlags::CODE.bits())
    }
}

bitflags::bitflags! {
    struct SenseFlags: u8 {
        const FILEMARK = 1 << 7;
        const EOM = 1 << 6;
        const ILI = 1 << 5;
        const KEY = 0x0f;
    }
}

/// Represents SCSI Sense Data, providing detailed error information.
#[repr(C)]
#[derive(Default, PartialEq)]
pub struct SenseData {
    /// Indicates if the information field is valid.
    pub valid: bool,
    /// The response code, indicating the format of the sense data.
    pub response_code: u8,
    /// The general category of the error.
    pub sense_key: u8,
    /// Incorrect Length Indicator.
    pub ili: bool,
    /// End-of-Medium indicator.
    pub eom: bool,
    /// Filemark indicator.
    pub filemark: bool,
    /// Command-specific information.
    pub information: u32,
    /// The length of the additional sense data.
    pub additional_len: u8,
    /// Command-specific information.
    pub cmd_specific: u32,
    /// Additional Sense Code.
    pub asc: u8,
    /// Additional Sense Code Qualifier.
    pub ascq: u8,
}

impl SenseData {
    /// Parses a byte buffer into a `SenseData` structure.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < FIXED_MIN_LEN {
            return Err(anyhow!("sense buffer too small: {}", buf.len()));
        }

        let maybe_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        let sense = if maybe_len + 2 == buf.len() && SenseFormat::decode(buf[2]).is_some()
        {
            &buf[2..]
        } else {
            buf
        };

        if sense.len() < FIXED_MIN_LEN {
            return Err(anyhow!(
                "sense payload too small after prefix stripping: {}",
                sense.len()
            ));
        }

        let format = SenseFormat::decode(sense[0]).ok_or_else(|| {
            anyhow!(
                "unknown sense response code 0x{:02x}",
                sense[0] & SenseResponseFlags::CODE.bits()
            )
        })?;
        match format {
            SenseFormat::CurrentFixed | SenseFormat::DeferredFixed => {
                Self::parse_fixed(sense, format)
            },
            SenseFormat::CurrentDescriptor | SenseFormat::DeferredDescriptor => {
                Err(anyhow!(
                    "descriptor-format sense (0x{:02x}) is not supported yet",
                    format as u8
                ))
            },
        }
    }

    fn parse_fixed(sense: &[u8], format: SenseFormat) -> Result<Self> {
        let valid = SenseResponseFlags::from_bits_retain(sense[0])
            .contains(SenseResponseFlags::VALID);
        let response_code = format as u8;
        let flags = SenseFlags::from_bits_retain(sense[2]);
        let filemark = flags.contains(SenseFlags::FILEMARK);
        let eom = flags.contains(SenseFlags::EOM);
        let ili = flags.contains(SenseFlags::ILI);
        let sense_key = (flags & SenseFlags::KEY).bits();

        let information = u32::from_be_bytes(
            sense[3..7]
                .try_into()
                .context("failed to read Information (3..6)")?,
        );

        let additional_len = sense[7];

        let needed = 8usize + (additional_len as usize);
        if sense.len() < needed {
            return Err(anyhow!(
                "sense length mismatch: have {}, need at least {} (additional_len={})",
                sense.len(),
                needed,
                additional_len
            ));
        }

        let cmd_specific = u32::from_be_bytes(
            sense[8..12]
                .try_into()
                .context("failed to read Cmd-specific (8..11)")?,
        );

        let asc = sense[12];
        let ascq = sense[13];

        Ok(SenseData {
            valid,
            response_code,
            sense_key,
            ili,
            eom,
            filemark,
            information,
            additional_len,
            cmd_specific,
            asc,
            ascq,
        })
    }
}

impl fmt::Debug for SenseData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenseData")
            .field("valid", &self.valid)
            .field(
                "response_code",
                &format_args!("{:#04x}", self.response_code),
            )
            .field("sense_key", &format_args!("{:#x}", self.sense_key))
            .field("filemark", &self.filemark)
            .field("eom", &self.eom)
            .field("ili", &self.ili)
            .field("information", &self.information)
            .field("additional_len", &self.additional_len)
            .field("cmd_specific", &self.cmd_specific)
            .field("asc", &format_args!("{:#04x}", self.asc))
            .field("ascq", &format_args!("{:#04x}", self.ascq))
            .field("description", &asc_ascq_to_str(self.asc, self.ascq))
            .finish()
    }
}

/// Converts an ASC/ASCQ code pair to a human-readable string.
#[inline]
pub fn asc_ascq_to_str(asc: u8, ascq: u8) -> &'static str {
    Entry::lookup(asc, ascq).unwrap_or("UNSPECIFIED / vendor specific")
}
