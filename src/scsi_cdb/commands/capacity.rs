// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use zerocopy::byteorder::big_endian::{U32, U64};

command!(ReadCapacity10,10,0x25,{
    reserved:u8, logical_block: U32, reserved2:[u8;2], pmi:u8,
});

impl ReadCapacity10 {
    pub fn new() -> Self {
        Self {
            operation_code: Self::OPCODE,
            reserved: 0,
            logical_block: U32::ZERO,
            reserved2: [0; 2],
            pmi: 0,
            control: 0,
        }
    }

    pub fn lba(mut self, lba: u32, pmi: bool) -> Self {
        self.logical_block = lba.into();
        self.pmi = pmi.into();
        self
    }
}

impl Default for ReadCapacity10 {
    fn default() -> Self {
        Self::new()
    }
}

command!(ReadCapacity16,16,0x9e,{
    service_action:u8, logical_block:U64, allocation_length:U32, pmi:u8,
});

impl ReadCapacity16 {
    /// Request the full 32-byte response.
    pub fn new() -> Self {
        Self {
            operation_code: Self::OPCODE,
            service_action: 0x10,
            logical_block: U64::ZERO,
            allocation_length: 32.into(),
            pmi: 0,
            control: 0,
        }
    }

    pub fn lba(mut self, lba: u64, pmi: bool) -> Self {
        self.logical_block = lba.into();
        self.pmi = pmi.into();
        self
    }

    pub fn allocation_length(mut self, len: u32) -> Self {
        self.allocation_length = len.into();
        self
    }
}

impl Default for ReadCapacity16 {
    fn default() -> Self {
        Self::new()
    }
}
