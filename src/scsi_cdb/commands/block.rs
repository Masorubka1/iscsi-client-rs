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

bitflags::bitflags! {
    struct BlockFlags: u8 {
        const PROTECT = 0b1110_0000;
        const DPO = 1 << 4;
        const FUA = 1 << 3;
        const FUA_NV = 1 << 1;
        const READ_WRITE = Self::PROTECT.bits() | Self::DPO.bits() | Self::FUA.bits();
    }
}

macro_rules! read_write_flags {
    ($name:ident, $mask:expr) => {
        impl $name {
            /// Set all supported flags, clearing reserved bits.
            pub fn flags(mut self, flags: u8) -> Self {
                self.flags = flags & ($mask).bits();
                self
            }

            /// Force unit access.
            pub fn fua(self, enabled: bool) -> Self {
                let mut flags = BlockFlags::from_bits_retain(self.flags);
                flags.set(BlockFlags::FUA, enabled);
                self.flags(flags.bits())
            }

            /// Disable page out.
            pub fn dpo(self, enabled: bool) -> Self {
                let mut flags = BlockFlags::from_bits_retain(self.flags);
                flags.set(BlockFlags::DPO, enabled);
                self.flags(flags.bits())
            }
        }
    };
}

read_write_flags!(Read10, BlockFlags::READ_WRITE);
read_write_flags!(Read16, BlockFlags::READ_WRITE);
read_write_flags!(Write10, BlockFlags::READ_WRITE | BlockFlags::FUA_NV);
read_write_flags!(Write16, BlockFlags::READ_WRITE);

impl XdWriteRead10 {
    pub fn flags(mut self, flags: u8) -> Self {
        self.flags = flags & (BlockFlags::PROTECT | BlockFlags::DPO).bits();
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
