//! Isolated concurrency models using the production implementations.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

#![cfg(iscsi_loom)]

// Compile the private connection-state implementation with instrumented
// atomics. ITT tests use the instrumented implementation from the library
// itself.
mod sync {
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU32, Ordering};
}
#[path = "../src/client/connection/state.rs"]
mod connection_state;

#[path = "loom/test_connection_state.rs"]
mod test_connection_state;
#[path = "loom/test_itt.rs"]
mod test_itt;

use iscsi_client_rs::models::{identifiers::Itt, snack::SnackRequestBuilder};
use loom::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering},
};
#[path = "../src/client/connection/recovery/status.rs"]
mod status;
#[path = "loom/test_recovery.rs"]
mod test_recovery;

use loom::sync::atomic::AtomicBool;
#[path = "../src/client/exchange/pending/request_token.rs"]
mod request_token;
#[path = "../src/client/connection/submission.rs"]
mod submission;
#[path = "loom/test_commands.rs"]
mod test_commands;

#[path = "../src/client/recycle.rs"]
mod recycle;
#[path = "loom/test_recycle.rs"]
mod test_recycle;
