// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev
// Layouts adapted from Microsoft OpenVMM (MIT, see LICENSE-OpenVMM).

use zerocopy::byteorder::big_endian::U16;

command!(TestUnitReady,6,0x00,{reserved:[u8;4]});
impl TestUnitReady {
    pub fn new() -> Self {
        Self {
            operation_code: Self::OPCODE,
            reserved: [0; 4],
            control: 0,
        }
    }
}
impl Default for TestUnitReady {
    fn default() -> Self {
        Self::new()
    }
}

command!(RequestSense,6,0x03,{desc:u8,reserved:[u8;2],allocation_length:u8});
impl RequestSense {
    pub fn new(allocation_length: u8) -> Self {
        Self {
            operation_code: Self::OPCODE,
            desc: 0,
            reserved: [0; 2],
            allocation_length,
            control: 0,
        }
    }

    pub fn descriptor_format(mut self, enabled: bool) -> Self {
        self.desc = enabled.into();
        self
    }
}

/// Page Control (PC) for MODE SENSE byte 2 (bits 7..6).
///
/// Specifies which set of mode parameters to return in the MODE SENSE response.
/// This determines whether to return current settings, changeable parameters,
/// default values, or saved parameters.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PageControl {
    /// Return current parameter values (0b00)
    Current = 0b00,
    /// Return changeable parameter values - indicates which parameters can be
    /// modified (0b01)
    Changeable = 0b01,
    /// Return default parameter values - factory defaults (0b10)
    Default = 0b10,
    /// Return saved parameter values - previously saved via MODE SELECT (0b11)
    Saved = 0b11,
}


command!(ModeSense6,6,0x1a,{flags:u8,page:u8,subpage:u8,allocation_length:u8});
command!(ModeSense10,10,0x5a,{flags:u8,page:u8,subpage:u8,reserved:[u8;3],allocation_length:U16});

impl ModeSense6 {
    pub fn new(page: u8, allocation_length: u8) -> Self {
        Self {
            operation_code: Self::OPCODE,
            flags: 8,
            page: page & 0x3f,
            subpage: 0,
            allocation_length,
            control: 0,
        }
    }
}

impl ModeSense10 {
    pub fn new(page: u8, allocation_length: u16) -> Self {
        Self {
            operation_code: Self::OPCODE,
            flags: 8,
            page: page & 0x3f,
            subpage: 0,
            reserved: [0; 3],
            allocation_length: allocation_length.into(),
            control: 0,
        }
    }

    pub fn long_lba(mut self, enable: bool) -> Self {
        self.flags = (self.flags & !0x10) | (u8::from(enable) << 4);
        self
    }
}

macro_rules! mode_options {
    ($name:ident) => {
        impl $name {
            pub fn disable_block_descriptors(mut self, disable: bool) -> Self {
                self.flags = (self.flags & !8) | (u8::from(disable) << 3);
                self
            }

            pub fn page_control(mut self, pc: PageControl) -> Self {
                self.page = (self.page & 0x3f) | ((pc as u8) << 6);
                self
            }

            pub fn subpage(mut self, value: u8) -> Self {
                self.subpage = value;
                self
            }
        }
    };
}
mode_options!(ModeSense6);
mode_options!(ModeSense10);
