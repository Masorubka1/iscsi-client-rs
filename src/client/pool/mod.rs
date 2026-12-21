//! Session registry and command dispatch.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod login;
mod registry;
mod shutdown;

pub use registry::Pool;

pub use super::session::{Connection, ExecuteEnv, Session};
