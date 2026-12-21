//! Request and response I/O scoped to a single state machine execution.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod pending;
mod responses;
use super::transport::RawPdu;
mod transaction;

pub use pending::TaskAborted;
pub(in crate::client) use pending::{PendingRequest, PendingRequests};
pub use transaction::Exchange;
