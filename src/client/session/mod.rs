//! Session identity, connections, and shared sequence numbers.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

pub(super) mod admission;
mod connections;
mod context;
mod execute;
mod task_management;

pub(super) use admission::{Admission, Permit};
pub use context::{Connection, ExecuteEnv, Session};
pub(super) use execute::RecoveryExhausted;
