// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Selective acknowledgments (RFC 7143 §11.16).

use anyhow::{Result, ensure};
use zerocopy::{
    BigEndian, FromBytes as ZFromBytes, Immutable, IntoBytes, KnownLayout, U32, U64,
};

use crate::{
    client::pdu_connection::FromBytes,
    models::{
        common::{BasicHeaderSegment, HEADER_LEN, SendingData},
        data_fromat::ZeroCopyType,
        identifiers::{Itt, Lun, Ttt},
        opcode::{BhsOpcode, Opcode},
    },
};

/// SNACKs use the original exchange and do not consume a CmdSN.
#[repr(C)]
#[derive(Debug, Default, ZFromBytes, Immutable, IntoBytes, KnownLayout)]
pub struct SnackRequest {
    opcode: u8,
    flags: u8,
    reserved: [u8; 6],
    pub lun: U64<BigEndian>,
    pub initiator_task_tag: U32<BigEndian>,
    pub target_transfer_tag: U32<BigEndian>,
    reserved_cmd_sn: [u8; 4],
    pub exp_stat_sn: U32<BigEndian>,
    reserved_sequence: [u8; 8],
    pub beg_run: U32<BigEndian>,
    pub run_length: U32<BigEndian>,
}

impl SnackRequest {
    pub fn data(itt: Itt, first: u32, count: u32, exp_stat_sn: u32) -> Self {
        Self {
            opcode: Opcode::SnackReq as u8,
            flags: 0x80,
            initiator_task_tag: itt.get().into(),
            target_transfer_tag: Ttt::NONE.into(),
            exp_stat_sn: exp_stat_sn.into(),
            beg_run: first.into(),
            run_length: count.into(),
            ..Self::default()
        }
    }

    /// Request a run of numbered responses on this connection.
    pub fn status(first: u32, count: u32, exp_stat_sn: u32) -> Self {
        Self {
            flags: 0x81,
            ..Self::data(Itt::RESERVED.into(), first, count, exp_stat_sn)
        }
    }

    /// Request resegmentation of all unacknowledged data.
    pub fn r_data(itt: Itt, tag: u32, exp_stat_sn: u32) -> Result<Self> {
        ensure!(tag != 0 && tag != u32::MAX, "invalid R-Data SNACK tag");
        Ok(Self {
            flags: 0x83,
            target_transfer_tag: tag.into(),
            ..Self::data(itt, 0, 0, exp_stat_sn)
        })
    }

    pub fn data_ack(lun: Lun, ttt: Ttt, next: u32, exp_stat_sn: u32) -> Self {
        Self {
            opcode: Opcode::SnackReq as u8,
            flags: 0x82,
            lun: lun.get().into(),
            initiator_task_tag: Itt::RESERVED.into(),
            target_transfer_tag: ttt.get().into(),
            exp_stat_sn: exp_stat_sn.into(),
            beg_run: next.into(),
            ..Self::default()
        }
    }
}

impl ZeroCopyType for SnackRequest {}

impl FromBytes for SnackRequest {
    fn from_bhs_bytes(bytes: &mut [u8]) -> Result<&mut Self> {
        let header = Self::mut_from_bytes(bytes)
            .map_err(|_| anyhow::anyhow!("invalid SNACK BHS"))?;
        ensure!(
            header.opcode == Opcode::SnackReq as u8
                && matches!(header.flags, 0x80..=0x83),
            "invalid SNACK opcode or flags"
        );
        ensure!(header.reserved == [0; 6], "unexpected SNACK AHS or data");
        Ok(header)
    }
}

impl SendingData for SnackRequest {
    fn get_final_bit(&self) -> bool {
        self.flags & 0x80 != 0
    }

    fn set_final_bit(&mut self) {
        self.flags |= 0x80;
    }

    fn get_continue_bit(&self) -> bool {
        false
    }

    fn set_continue_bit(&mut self) {}
}

impl BasicHeaderSegment for SnackRequest {
    fn to_bhs_bytes(&self, buf: &mut [u8]) -> Result<()> {
        ensure!(buf.len() == HEADER_LEN, "invalid SNACK header length");
        buf.copy_from_slice(self.as_bytes());
        Ok(())
    }

    fn get_opcode(&self) -> Result<BhsOpcode> {
        self.opcode.try_into()
    }

    fn get_initiator_task_tag(&self) -> Itt {
        self.initiator_task_tag.get().into()
    }

    fn get_ahs_length_bytes(&self) -> usize {
        0
    }

    fn set_ahs_length_bytes(&mut self, _: u8) {}

    fn get_data_length_bytes(&self) -> usize {
        0
    }

    fn set_data_length_bytes(&mut self, _: u32) {}
}
