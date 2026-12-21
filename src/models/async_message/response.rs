// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::{Result, ensure};
use zerocopy::{
    BigEndian, FromBytes as ZFromBytes, Immutable, IntoBytes, KnownLayout, U16, U32, U64,
};

use crate::{
    client::pdu_connection::FromBytes,
    models::{
        common::{BasicHeaderSegment, HEADER_LEN, PduFlags, SendingData},
        data_fromat::ZeroCopyType,
        identifiers::Itt,
        opcode::{BhsOpcode, Opcode},
    },
};

#[repr(C)]
#[derive(Debug, Default, ZFromBytes, Immutable, IntoBytes, KnownLayout)]
pub struct AsyncMessage {
    opcode: u8,
    flags: u8,
    reserved: [u8; 2],
    ahs: u8,
    length: [u8; 3],
    pub lun: U64<BigEndian>,
    itt: U32<BigEndian>,
    reserved_tag: U32<BigEndian>,
    pub stat_sn: U32<BigEndian>,
    pub exp_cmd_sn: U32<BigEndian>,
    pub max_cmd_sn: U32<BigEndian>,
    pub event: u8,
    pub vendor_code: u8,
    pub parameter1: U16<BigEndian>,
    pub parameter2: U16<BigEndian>,
    pub parameter3: U16<BigEndian>,
    reserved_tail: [u8; 4],
}

impl ZeroCopyType for AsyncMessage {}

impl FromBytes for AsyncMessage {
    fn from_bhs_bytes(bytes: &mut [u8]) -> Result<&mut Self> {
        let header = Self::mut_from_bytes(bytes)
            .map_err(|_| anyhow::anyhow!("invalid Async Message BHS"))?;
        ensure!(
            header.opcode == Opcode::AsyncMessage as u8
                && header.flags == PduFlags::FINAL.bits()
                && header.itt.get() == Itt::RESERVED,
            "invalid Async Message"
        );
        Ok(header)
    }
}

impl SendingData for AsyncMessage {
    fn get_final_bit(&self) -> bool {
        PduFlags::from_bits_retain(self.flags).contains(PduFlags::FINAL)
    }

    fn set_final_bit(&mut self) {
        self.flags |= PduFlags::FINAL.bits();
    }

    fn get_continue_bit(&self) -> bool {
        false
    }

    fn set_continue_bit(&mut self) {}
}

impl BasicHeaderSegment for AsyncMessage {
    fn to_bhs_bytes(&self, buf: &mut [u8]) -> Result<()> {
        ensure!(
            buf.len() == HEADER_LEN,
            "invalid Async Message header length"
        );
        buf.copy_from_slice(self.as_bytes());
        Ok(())
    }

    fn get_opcode(&self) -> Result<BhsOpcode> {
        self.opcode.try_into()
    }

    fn get_initiator_task_tag(&self) -> Itt {
        self.itt.get().into()
    }

    fn get_ahs_length_bytes(&self) -> usize {
        usize::from(self.ahs) * 4
    }

    fn set_ahs_length_bytes(&mut self, len: u8) {
        self.ahs = len >> 2;
    }

    fn get_data_length_bytes(&self) -> usize {
        u32::from_be_bytes([0, self.length[0], self.length[1], self.length[2]]) as usize
    }

    fn set_data_length_bytes(&mut self, len: u32) {
        self.length.copy_from_slice(&len.to_be_bytes()[1..]);
    }
}
