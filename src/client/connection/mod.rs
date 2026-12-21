//! TCP connection lifecycle and session binding.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod lifecycle;
mod read;
mod recovery;
mod state;
mod submission;
mod write;

// The isolated Loom harness supplies instrumented atomics to submission.
use std::sync::atomic::{AtomicU32, Ordering};

pub use lifecycle::ClientConnection;
