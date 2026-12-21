// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Asynchronous target notifications (RFC 7143 §11.9).

mod event;
pub mod response;

pub(crate) use event::AsyncEvent;
pub use response::AsyncMessage;
