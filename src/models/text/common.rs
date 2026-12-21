//! This module defines common structures for iSCSI Text PDUs.
//! It includes flags for handling text-based key-value pairs.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::models::common::PduFlags;

/// A zero-copy wrapper for the flags in a Text PDU.
#[repr(transparent)]
#[derive(Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct RawStageFlags(u8);

impl RawStageFlags {
    /// Checks if the Final (F) bit is set.
    #[inline]
    pub const fn get_final_bit(&self) -> bool {
        PduFlags::from_bits_retain(self.0).contains(PduFlags::FINAL)
    }

    /// Toggles the Final (F) bit.
    #[inline]
    pub fn set_final_bit(&mut self) {
        self.0 ^= PduFlags::FINAL.bits()
    }

    /// Checks if the Continue (C) bit is set.
    #[inline]
    pub const fn get_continue_bit(&self) -> bool {
        PduFlags::from_bits_retain(self.0).contains(PduFlags::CONTINUE)
    }

    /// Toggles the Continue (C) bit.
    #[inline]
    pub fn set_continue_bit(&mut self) {
        self.0 ^= PduFlags::CONTINUE.bits()
    }
}
