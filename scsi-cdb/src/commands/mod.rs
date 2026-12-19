// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

// A command has a fixed wire layout, a final CONTROL byte and no native
// padding.
macro_rules! command {
    ($name:ident, $size:literal, $opcode:literal, { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Debug, Copy, Clone, zerocopy::IntoBytes, zerocopy::Immutable)]
        #[repr(C)]
        #[must_use]
        pub struct $name {
            operation_code: u8,
            $($field: $ty,)*
            control: u8,
        }

        const _: () = assert!(size_of::<$name>() == $size && $size <= 16);

        impl $name {
            pub const OPCODE: u8 = $opcode;

            pub fn control(mut self, value: u8) -> Self {
                self.control = value;
                self
            }

            /// Native command bytes without transport padding.
            pub fn as_bytes(&self) -> &[u8] {
                zerocopy::IntoBytes::as_bytes(self)
            }

            /// Zero-padded command field for an iSCSI basic header.
            pub fn build(self) -> [u8; 16] {
                let mut bytes = [0; 16];
                bytes[..$size].copy_from_slice(self.as_bytes());
                bytes
            }
        }
    };
}

mod block;
mod capacity;
mod inquiry;
mod sense;
mod unmap;
pub use block::*;
pub use capacity::*;
pub use inquiry::*;
pub use sense::*;
pub use unmap::Unmap;
