// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Selective acknowledgments (RFC 7143 §11.16).

mod error;
pub mod request;

pub(crate) use error::SnackRejected;
pub use request::{SnackRequest, SnackRequestBuilder, SnackType};
