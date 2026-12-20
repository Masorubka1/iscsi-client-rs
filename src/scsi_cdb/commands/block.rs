// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev
// Layouts adapted from Microsoft OpenVMM (MIT, see LICENSE-OpenVMM).

use zerocopy::byteorder::big_endian::{U16, U32, U64};

macro_rules! block10 {
    ($name:ident, $opcode:literal) => {
        command!($name, 10, $opcode, {
            flags: u8, logical_block: U32, group: u8, transfer_blocks: U16,
        });
        impl $name {
            pub fn new(lba: u32, blocks: u16) -> Self {
                Self { operation_code: Self::OPCODE, flags: 0, logical_block: lba.into(),
                       group: 0, transfer_blocks: blocks.into(), control: 0 }
            }
        }
    };
}

macro_rules! block16 {
    ($name:ident, $opcode:literal) => {
        command!($name, 16, $opcode, {
            flags: u8, logical_block: U64, transfer_blocks: U32, group: u8,
        });
        impl $name {
            pub fn new(lba: u64, blocks: u32) -> Self {
                Self { operation_code: Self::OPCODE, flags: 0, logical_block: lba.into(),
                       group: 0, transfer_blocks: blocks.into(), control: 0 }
            }
        }
    };
}

block10!(Read10, 0x28);
block10!(Write10, 0x2a);
block10!(XdWriteRead10, 0x53);
block16!(Read16, 0x88);
block16!(Write16, 0x8a);

macro_rules! read_write_flags {
    ($name:ident, $mask:literal) => {
        impl $name {
            /// Set all supported flags, clearing reserved bits.
            pub fn flags(mut self, flags: u8) -> Self {
                self.flags = flags & $mask;
                self
            }

            /// Force unit access.
            pub fn fua(self, enabled: bool) -> Self {
                self.flags((self.flags & !0x08) | (u8::from(enabled) << 3))
            }

            /// Disable page out.
            pub fn dpo(self, enabled: bool) -> Self {
                self.flags((self.flags & !0x10) | (u8::from(enabled) << 4))
            }
        }
    };
}

read_write_flags!(Read10, 0xf8);
read_write_flags!(Read16, 0xf8);
read_write_flags!(Write10, 0xfa);
read_write_flags!(Write16, 0xf8);

impl XdWriteRead10 {
    pub fn flags(mut self, flags: u8) -> Self {
        self.flags = flags & 0xf0;
        self
    }
}

// WRITE SAME transfers one logical block regardless of the destination count.
command!(WriteSame10, 10, 0x41, {
    flags: u8, logical_block: U32, group: u8, transfer_blocks: U16,
});
command!(WriteSame16, 16, 0x93, {
    flags: u8, logical_block: U64, transfer_blocks: U32, group: u8,
});

macro_rules! write_same {
    ($name:ident, $address:ty, $count:ty) => {
        impl $name {
            /// Repeat one block over a bounded range. Reject zero to avoid an
            /// implicit write through the end of the device.
            pub fn new(lba: $address, blocks: $count) -> anyhow::Result<Self> {
                anyhow::ensure!(blocks != 0, "WRITE SAME requires a nonzero block count");
                anyhow::ensure!(
                    lba.checked_add(<$address>::from(blocks - 1)).is_some(),
                    "WRITE SAME range overflows the address space"
                );
                Ok(Self {
                    operation_code: Self::OPCODE,
                    flags: 0,
                    logical_block: lba.into(),
                    group: 0,
                    transfer_blocks: blocks.into(),
                    control: 0,
                })
            }
        }
    };
}

write_same!(WriteSame10, u32, u16);
write_same!(WriteSame16, u64, u32);
