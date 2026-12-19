// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod commands;
pub mod compat;
pub mod responses;
pub use commands::*;
