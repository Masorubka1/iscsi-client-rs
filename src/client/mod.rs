//! This module manages client connections, sessions, and the session pool.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

#![allow(clippy::module_inception)]
/// The main iSCSI client implementation.
pub mod client;
#[cfg(test)]
mod client_faults_tests;
mod common;
mod connection_state;
/// Traits for handling PDU serialization and deserialization.
pub mod pdu_connection;
mod pending_requests;
/// Manages a pool of iSCSI sessions.
pub mod pool_sessions;
/// Session state, command execution, and recovery.
pub mod session;
mod transport;

#[cfg(test)]
#[path = "../../tests/unit_tests/test_pending_requests.rs"]
mod test_pending_requests;
