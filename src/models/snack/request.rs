// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! SNACK Request PDU (RFC 7143 §11.16).

use anyhow::{Result, bail, ensure};
use zerocopy::{
    BigEndian, FromBytes as ZFromBytes, Immutable, IntoBytes, KnownLayout, U32, U64,
};

use crate::{
    client::pdu_connection::FromBytes,
    models::{
        common::{BasicHeaderSegment, HEADER_LEN, PduFlags, SendingData},
        data_fromat::ZeroCopyType,
        identifiers::{Itt, Lun, StatSn, Ttt},
        opcode::{BhsOpcode, Opcode, RawBhsOpcode},
    },
};

bitflags::bitflags! {
    struct SnackFlags: u8 {
        const FINAL = PduFlags::FINAL.bits();
        const TYPE = 0x0f;
    }
}

/// SNACK types.
#[repr(u8)]
#[derive(zerocopy::TryFromBytes, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnackType {
    /// Retransmit Data-In or R2T PDUs.
    DataOrR2t = 0,
    /// Retransmit numbered responses.
    Status = 1,
    /// Acknowledge received Data-In PDUs.
    DataAck = 2,
    /// Resegment all unacknowledged data.
    RData = 3,
}

impl TryFrom<u8> for SnackType {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        <Self as zerocopy::TryFromBytes>::try_read_from_bytes(&[value])
            .map_err(|_| anyhow::anyhow!("unsupported SNACK type {value}"))
    }
}

/// 48-byte SNACK Request BHS.
///
/// SNACKs use the original exchange and do not consume a CmdSN.
#[repr(C)]
#[derive(Debug, Default, PartialEq, ZFromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct SnackRequest {
    pub opcode: RawBhsOpcode,         // Byte 0: `Opcode::SnackReq`
    pub flags: u8,                    // Byte 1: Final bit + SNACK type
    reserved0: [u8; 2],               // Bytes 2..4: reserved
    pub total_ahs_length: u8,         // Byte 4: always 0
    pub data_segment_length: [u8; 3], // Bytes 5..8: always 0
    pub lun: U64<BigEndian>,          // Bytes 8..16: LUN (DataACK only)
    pub initiator_task_tag: U32<BigEndian>, // Bytes 16..20: ITT
    pub target_transfer_tag: U32<BigEndian>, // Bytes 20..24: TTT or SNACK Tag
    reserved1: [u8; 4],               // Bytes 24..28: reserved
    pub exp_stat_sn: U32<BigEndian>,  // Bytes 28..32: ExpStatSN
    reserved2: [u8; 8],               // Bytes 32..40: reserved
    pub beg_run: U32<BigEndian>,      // Bytes 40..44: BegRun
    pub run_length: U32<BigEndian>,   // Bytes 44..48: RunLength
}

impl SnackRequest {
    pub fn snack_type(&self) -> Result<SnackType> {
        SnackType::try_from(self.flags & SnackFlags::TYPE.bits())
    }

    pub fn to_bhs_bytes(&self, buf: &mut [u8]) -> Result<()> {
        if buf.len() != HEADER_LEN {
            bail!("buffer length must be {HEADER_LEN}, got {}", buf.len());
        }
        buf.copy_from_slice(self.as_bytes());
        Ok(())
    }

    pub fn from_bhs_bytes(buf: &mut [u8]) -> Result<&mut Self> {
        let header = <Self as zerocopy::FromBytes>::mut_from_bytes(buf)
            .map_err(|error| anyhow::anyhow!("invalid SNACK BHS: {error}"))?;
        if header.opcode.opcode_known() != Some(Opcode::SnackReq) || header.opcode.i() {
            bail!("invalid SNACK opcode");
        }
        if !header.get_final_bit()
            || SnackFlags::from_bits(header.flags).is_none()
            || header.snack_type().is_err()
        {
            bail!("invalid SNACK flags {:#04x}", header.flags);
        }
        if header.reserved0 != [0; 2]
            || header.total_ahs_length != 0
            || header.get_data_length_bytes() != 0
        {
            bail!("SNACK must not contain AHS or data");
        }
        Ok(header)
    }
}

/// Builder for SNACK requests.
#[derive(Debug)]
pub struct SnackRequestBuilder {
    pub header: SnackRequest,
}

impl SnackRequestBuilder {
    fn new(snack_type: SnackType, itt: Itt) -> Self {
        let mut opcode = RawBhsOpcode::default();
        opcode.set_opcode_known(Opcode::SnackReq);
        Self {
            header: SnackRequest {
                opcode,
                flags: SnackFlags::FINAL.bits() | snack_type as u8,
                initiator_task_tag: itt.get().into(),
                target_transfer_tag: Ttt::NONE.into(),
                ..Default::default()
            },
        }
    }

    /// Builds a Data/R2T SNACK for `count` PDUs starting at DataSN/R2TSN
    /// `first`. A `count` of 0 requests all following PDUs.
    pub fn data(itt: Itt, first: u32, count: u32) -> Self {
        let mut builder = Self::new(SnackType::DataOrR2t, itt);
        builder.header.beg_run.set(first);
        builder.header.run_length.set(count);
        builder
    }

    /// Builds a Status SNACK for `count` responses starting at StatSN `first`.
    pub fn status(first: u32, count: u32) -> Self {
        let mut builder = Self::new(SnackType::Status, Itt::RESERVED.into());
        builder.header.beg_run.set(first);
        builder.header.run_length.set(count);
        builder
    }

    /// Builds a DataACK SNACK acknowledging every Data-In before DataSN
    /// `next`. `ttt` is copied from the Data-In that requested the ACK.
    pub fn data_ack(lun: Lun, ttt: Ttt, next: u32) -> Self {
        let mut builder = Self::new(SnackType::DataAck, Itt::RESERVED.into());
        builder.header.lun.set(lun.get());
        builder.header.target_transfer_tag.set(ttt.get());
        builder.header.beg_run.set(next);
        builder
    }

    /// Builds an R-Data SNACK identified by the SNACK Tag `tag`.
    pub fn r_data(itt: Itt, tag: u32) -> Result<Self> {
        ensure!(tag != 0 && tag != u32::MAX, "invalid R-Data SNACK tag");
        let mut builder = Self::new(SnackType::RData, itt);
        builder.header.target_transfer_tag.set(tag);
        Ok(builder)
    }

    pub fn exp_stat_sn(mut self, value: StatSn) -> Self {
        self.header.exp_stat_sn.set(value.get());
        self
    }
}

impl ZeroCopyType for SnackRequest {}

impl FromBytes for SnackRequest {
    fn from_bhs_bytes(bytes: &mut [u8]) -> Result<&mut Self> {
        Self::from_bhs_bytes(bytes)
    }
}

impl SendingData for SnackRequest {
    fn get_final_bit(&self) -> bool {
        SnackFlags::from_bits_retain(self.flags).contains(SnackFlags::FINAL)
    }

    fn set_final_bit(&mut self) {
        self.flags |= SnackFlags::FINAL.bits();
    }

    fn get_continue_bit(&self) -> bool {
        false
    }

    fn set_continue_bit(&mut self) {}
}

impl BasicHeaderSegment for SnackRequest {
    fn to_bhs_bytes(&self, buf: &mut [u8]) -> Result<()> {
        self.to_bhs_bytes(buf)
    }

    fn get_opcode(&self) -> Result<BhsOpcode> {
        BhsOpcode::try_from(self.opcode.raw())
    }

    fn get_initiator_task_tag(&self) -> Itt {
        self.initiator_task_tag.get().into()
    }

    fn get_ahs_length_bytes(&self) -> usize {
        self.total_ahs_length as usize * 4
    }

    fn set_ahs_length_bytes(&mut self, len: u8) {
        self.total_ahs_length = len >> 2;
    }

    fn get_data_length_bytes(&self) -> usize {
        u32::from_be_bytes([
            0,
            self.data_segment_length[0],
            self.data_segment_length[1],
            self.data_segment_length[2],
        ]) as usize
    }

    fn set_data_length_bytes(&mut self, len: u32) {
        self.data_segment_length
            .copy_from_slice(&len.to_be_bytes()[1..]);
    }
}
