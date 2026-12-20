//! SCSI UNMAP parameter list and command.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::{Result, ensure};
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::big_endian::{U16, U32, U64},
};

command!(UnmapCdb, 10, 0x42, {
    reserved: [u8; 6], parameter_list_length: U16,
});

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct Header {
    data_length: U16,
    descriptor_length: U16,
    reserved: [u8; 4],
}

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct Descriptor {
    lba: U64,
    blocks: U32,
    reserved: [u8; 4],
}

/// Deallocate one or more ranges. The caller must respect the target's
/// provisioning support and block limits.
#[derive(Debug, Clone)]
pub struct Unmap {
    cdb: UnmapCdb,
    parameters: Vec<u8>,
}

impl Unmap {
    /// Each pair is a starting LBA and a nonzero number of logical blocks.
    pub fn new(ranges: &[(u64, u32)]) -> Result<Self> {
        ensure!(!ranges.is_empty(), "UNMAP requires at least one range");
        const MAX_RANGES: usize =
            (u16::MAX as usize - size_of::<Header>()) / size_of::<Descriptor>();
        ensure!(
            ranges.len() <= MAX_RANGES,
            "UNMAP parameter list exceeds 65535 bytes"
        );

        let descriptors = ranges.len() * size_of::<Descriptor>();
        let len = size_of::<Header>() + descriptors;
        let header = Header {
            data_length: ((len - 2) as u16).into(),
            descriptor_length: (descriptors as u16).into(),
            reserved: [0; 4],
        };
        let mut parameters = Vec::with_capacity(len);
        parameters.extend_from_slice(header.as_bytes());
        for &(lba, blocks) in ranges {
            ensure!(blocks > 0, "UNMAP requires nonzero block counts");
            ensure!(
                lba.checked_add(u64::from(blocks - 1)).is_some(),
                "UNMAP range overflows LBA"
            );
            let descriptor = Descriptor {
                lba: lba.into(),
                blocks: blocks.into(),
                reserved: [0; 4],
            };
            parameters.extend_from_slice(descriptor.as_bytes());
        }
        let cdb = UnmapCdb {
            operation_code: UnmapCdb::OPCODE,
            reserved: [0; 6],
            parameter_list_length: (len as u16).into(),
            control: 0,
        };
        Ok(Self { cdb, parameters })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.cdb.as_bytes()
    }

    pub fn control(mut self, value: u8) -> Self {
        self.cdb = self.cdb.control(value);
        self
    }

    /// Return the padded command and its matching Data-Out payload.
    pub fn build(self) -> ([u8; 16], Vec<u8>) {
        (self.cdb.build(), self.parameters)
    }
}
