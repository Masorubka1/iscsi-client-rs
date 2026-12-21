// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use super::AsyncMessage;

/// AsyncEvent codes (RFC 7143 §11.9.1).
mod code {
    pub(super) const SCSI: u8 = 0;
    pub(super) const REQUEST_LOGOUT: u8 = 1;
    pub(super) const DROP_CONNECTION: u8 = 2;
    pub(super) const DROP_SESSION: u8 = 3;
    pub(super) const VENDOR: u8 = 255;
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AsyncEvent {
    /// A SCSI asynchronous event, reported in the sense data.
    Scsi,
    /// The target asks the initiator to log out this connection.
    RequestLogout,
    /// The target will drop (or has dropped) the given connection.
    DropConnection(crate::models::identifiers::Cid),
    /// The target will drop (or has dropped) every connection of the session.
    DropSession,
    Vendor,
    /// Includes the parameter-negotiation request (4) and reserved codes.
    Unsupported(u8),
}

impl AsyncMessage {
    pub(crate) fn notification(&self) -> AsyncEvent {
        match self.event {
            code::SCSI => AsyncEvent::Scsi,
            code::REQUEST_LOGOUT => AsyncEvent::RequestLogout,
            code::DROP_CONNECTION => {
                AsyncEvent::DropConnection(self.parameter1.get().into())
            },
            code::DROP_SESSION => AsyncEvent::DropSession,
            code::VENDOR => AsyncEvent::Vendor,
            other => AsyncEvent::Unsupported(other),
        }
    }
}
