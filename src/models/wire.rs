// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! One mapping for enums that retain unknown or vendor-specific bytes.
//! Rust discriminants of payload variants are not their wire values.

macro_rules! wire_code {
    (
        $(#[$meta:meta])* pub enum $name:ident {
            $( $(#[$doc:meta])* $variant:ident $(($payload:ty))? $(= $code:literal)?, )+
        }
    ) => {
        $(#[$meta])*
        pub enum $name {
            $( $(#[$doc])* $variant $(($payload))? $(= $code)?, )+
        }

        impl $name {
            const fn known(byte: u8) -> Option<Self> {
                match byte {
                    $( $( $code => Some(Self::$variant), )? )+
                    _ => None,
                }
            }

            const fn wire_byte(&self) -> u8 {
                match self {
                    $(
                        $( Self::$variant => $code, )?
                        $( Self::$variant(byte) => {
                            let byte: &$payload = byte;
                            *byte
                        }, )?
                    )+
                }
            }
        }
    };
}

pub(crate) use wire_code;
