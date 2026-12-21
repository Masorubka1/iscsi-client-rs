//! TCP transport for sending and receiving complete iSCSI PDUs.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

pub mod codec;
mod reader;
mod tcp;
mod timeout;
mod watchdog;

pub(crate) use reader::RawPdu;
#[cfg(test)]
pub(super) use reader::ReadBuffers;
pub(super) use reader::{IncomingPdu, PduReader};
pub(super) use tcp::Transport;
pub(super) use timeout::is_timeout_error;
#[cfg(test)]
pub(super) use watchdog::{IoWatch, Side};
