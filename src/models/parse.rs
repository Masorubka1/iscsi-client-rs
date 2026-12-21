//! This module provides utilities for parsing iSCSI Protocol Data Units (PDUs).
//! It defines a generic `Pdu` enum that can represent any PDU type and provides
//! a function to parse a PDU from its Basic Header Segment (BHS) bytes.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::Result;
use enum_dispatch::enum_dispatch;

use crate::{
    client::pdu_connection::FromBytes,
    models::{
        async_message::AsyncMessage,
        command::{request::ScsiCommandRequest, response::ScsiCommandResponse},
        common::{BasicHeaderSegment, SendingData},
        data::{request::ScsiDataOut, response::ScsiDataIn},
        identifiers::Itt,
        login::{request::LoginRequest, response::LoginResponse},
        logout::{request::LogoutRequest, response::LogoutResponse},
        nop::{request::NopOutRequest, response::NopInResponse},
        opcode::{BhsOpcode, Opcode},
        ready_2_transfer::response::ReadyToTransfer,
        reject::response::RejectPdu,
        snack::SnackRequest,
        task_management::{
            request::TaskManagementRequest, response::TaskManagementResponse,
        },
        text::{request::TextRequest, response::TextResponse},
    },
};

/// An enum representing any iSCSI Protocol Data Unit (PDU).
/// This enum dispatches to the `BasicHeaderSegment` and `SendingData` traits.
#[enum_dispatch(BasicHeaderSegment, SendingData)]
#[derive(Debug)]
pub enum Pdu<'a> {
    NopOutRequest(&'a mut NopOutRequest),
    ScsiCommandRequest(&'a mut ScsiCommandRequest),
    TaskManagementRequest(&'a mut TaskManagementRequest),
    TaskManagementResponse(&'a mut TaskManagementResponse),
    TextRequest(&'a mut TextRequest),
    LoginRequest(&'a mut LoginRequest),
    ScsiDataOut(&'a mut ScsiDataOut),
    NopInResponse(&'a mut NopInResponse),
    ScsiCommandResponse(&'a mut ScsiCommandResponse),
    TextResponse(&'a mut TextResponse),
    LoginResponse(&'a mut LoginResponse),
    ScsiDataIn(&'a mut ScsiDataIn),
    SnackRequest(&'a mut SnackRequest),
    AsyncMessage(&'a mut AsyncMessage),
    RejectPdu(&'a mut RejectPdu),
    ReadyToTransfer(&'a mut ReadyToTransfer),
    LogoutRequest(&'a mut LogoutRequest),
    LogoutResponse(&'a mut LogoutResponse),
}

impl<'a> Pdu<'a> {
    /// Parses a PDU from its Basic Header Segment (BHS) bytes.
    pub fn from_bhs_bytes(bytes: &'a mut [u8]) -> Result<Self> {
        let bhs = BhsOpcode::from_header(bytes)?;
        match bhs.opcode {
            Opcode::NopOut => {
                let req = NopOutRequest::from_bhs_bytes(bytes)?;
                Ok(Pdu::NopOutRequest(req))
            },
            Opcode::NopIn => {
                let req = NopInResponse::from_bhs_bytes(bytes)?;
                Ok(Pdu::NopInResponse(req))
            },
            Opcode::ScsiCommandReq => {
                let req = ScsiCommandRequest::from_bhs_bytes(bytes)?;
                Ok(Pdu::ScsiCommandRequest(req))
            },
            Opcode::ScsiCommandResp => {
                let req = ScsiCommandResponse::from_bhs_bytes(bytes)?;
                Ok(Pdu::ScsiCommandResponse(req))
            },
            Opcode::TextReq => {
                let req = TextRequest::from_bhs_bytes(bytes)?;
                Ok(Pdu::TextRequest(req))
            },
            Opcode::TextResp => {
                let rsp = TextResponse::from_bhs_bytes(bytes)?;
                Ok(Pdu::TextResponse(rsp))
            },
            Opcode::LoginReq => {
                let req = LoginRequest::from_bhs_bytes(bytes)?;
                Ok(Pdu::LoginRequest(req))
            },
            Opcode::ScsiDataOut => {
                let req = ScsiDataOut::from_bhs_bytes(bytes)?;
                Ok(Pdu::ScsiDataOut(req))
            },
            Opcode::LoginResp => {
                let rsp = LoginResponse::from_bhs_bytes(bytes)?;
                Ok(Pdu::LoginResponse(rsp))
            },
            Opcode::SnackReq => {
                Ok(Pdu::SnackRequest(SnackRequest::from_bhs_bytes(bytes)?))
            },
            Opcode::AsyncMessage => {
                Ok(Pdu::AsyncMessage(AsyncMessage::from_bhs_bytes(bytes)?))
            },
            Opcode::Reject => {
                let rsp = RejectPdu::from_bhs_bytes(bytes)?;
                Ok(Pdu::RejectPdu(rsp))
            },
            Opcode::ScsiDataIn => {
                let req = ScsiDataIn::from_bhs_bytes(bytes)?;
                Ok(Pdu::ScsiDataIn(req))
            },
            Opcode::ReadyToTransfer => {
                let req = ReadyToTransfer::from_bhs_bytes(bytes)?;
                Ok(Pdu::ReadyToTransfer(req))
            },
            Opcode::LogoutReq => {
                let req = LogoutRequest::from_bhs_bytes(bytes)?;
                Ok(Pdu::LogoutRequest(req))
            },
            Opcode::LogoutResp => {
                let req = LogoutResponse::from_bhs_bytes(bytes)?;
                Ok(Pdu::LogoutResponse(req))
            },
            Opcode::ScsiTaskMgmtReq => Ok(Pdu::TaskManagementRequest(
                TaskManagementRequest::from_bhs_bytes(bytes)?,
            )),
            Opcode::ScsiTaskMgmtResp => Ok(Pdu::TaskManagementResponse(
                TaskManagementResponse::from_bhs_bytes(bytes)?,
            )),
        }
    }
}

impl Pdu<'_> {
    /// Return the unpadded data and report digest failures separately so
    /// recovery can request retransmission before interpreting the data.
    pub(crate) fn recovery_data<'b>(
        &self,
        payload: &'b [u8],
        header_digest: bool,
        data_digest: bool,
    ) -> Result<(&'b [u8], bool)> {
        let len = self.get_data_length_bytes();
        anyhow::ensure!(
            !matches!(self, Self::ReadyToTransfer(_)) || len == 0,
            "R2T has data"
        );
        let start = self.get_ahs_length_bytes() + self.get_header_diggest(header_digest);
        let padded = len + crate::models::data_fromat::pad_len(len);
        let digest_len = self.get_data_diggest(data_digest);
        anyhow::ensure!(
            payload.len() == start + padded + digest_len,
            "invalid response segment length"
        );
        let (body, digest) = payload[start..].split_at(padded);
        Ok((
            &body[..len],
            digest_len != 0 && crc32c::crc32c(body).to_le_bytes() != digest,
        ))
    }

    /// Full-feature responses carry StatSN even when the value does not
    /// advance. Data-In without S has no valid StatSN.
    pub(crate) fn status_sn(&self) -> Result<Option<u32>> {
        let sn = match self {
            Self::ScsiDataIn(h) => {
                return Ok(h.flags.s().then(|| h.stat_sn_or_rsvd.get()));
            },
            Self::ScsiCommandResponse(h) => h.stat_sn.get(),
            Self::TaskManagementResponse(h) => h.stat_sn.get(),
            Self::ReadyToTransfer(h) => h.stat_sn.get(),
            Self::AsyncMessage(h) => h.stat_sn.get(),
            Self::RejectPdu(h) => h.stat_sn.get(),
            Self::NopInResponse(h) => h.stat_sn.get(),
            Self::TextResponse(h) => h.stat_sn.get(),
            Self::LogoutResponse(h) => h.stat_sn.get(),
            _ => anyhow::bail!(
                "unexpected full-feature opcode {:?}",
                self.get_opcode()?.opcode
            ),
        };
        Ok(Some(sn))
    }

    /// Refresh the acknowledgement after acquiring the socket writer.
    pub(crate) fn refresh_exp_stat_sn(&mut self, current: u32) -> Result<bool> {
        let field = match self {
            Self::ScsiCommandRequest(h) => &mut h.exp_stat_sn,
            Self::ScsiDataOut(h) => &mut h.exp_stat_sn,
            Self::NopOutRequest(h) => &mut h.exp_stat_sn,
            Self::TaskManagementRequest(h) => &mut h.exp_stat_sn,
            Self::TextRequest(h) => &mut h.exp_stat_sn,
            Self::LogoutRequest(h) => &mut h.exp_stat_sn,
            Self::SnackRequest(h) => &mut h.exp_stat_sn,
            _ => anyhow::bail!(
                "unexpected outgoing opcode {:?}",
                self.get_opcode()?.opcode
            ),
        };
        let changed = field.get() != current;
        field.set(current);
        Ok(changed)
    }
}
