//! iSCSI connections, request exchanges, and session management.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod cancellation;
pub mod connection;
mod exchange;
pub mod pool;
mod recycle;
pub mod session;
mod transport;
mod wait_set;

// Preserve the original public import paths.
pub use connection as client;
pub use exchange::{Exchange, TaskAborted};
pub use pool as pool_sessions;
pub use transport::codec as pdu_connection;

#[cfg(test)]
#[path = "../../tests/unit_tests/client/mod.rs"]
mod tests;
