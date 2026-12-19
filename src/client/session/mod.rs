//! Session identity, connections, and shared sequence numbers.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod connections;
mod execute;
mod task_management;
use std::sync::{Arc, atomic::AtomicU32};

use anyhow::{Context, Result};
use dashmap::DashMap;
pub(super) use execute::RecoveryExhausted;
use tokio_util::sync::CancellationToken;

use crate::{
    client::connection::ClientConnection,
    models::identifiers::{Cid, Isid, IttGen, Tsih},
};

/// Per-connection state within an iSCSI session
///
/// Represents a single TCP connection within an iSCSI session. A session may
/// have multiple connections (Multi-Connection per Session - MC/S) for
/// increased throughput.
#[derive(Debug)]
pub struct Connection {
    /// Connection ID - unique identifier for this connection within the session
    /// Identifier of this connection within its session.
    pub cid: Cid,
    /// Reference to the underlying client connection handling TCP communication
    pub conn: Arc<ClientConnection>,
    /// Next Expected StatSN (ACK). Bumped when we accept a reply from target.
    /// Used to track the sequence of status responses from the target.
    pub exp_stat_sn: Arc<AtomicU32>,
}

/// Per-session state identified by ISID+TSIH combination
///
/// Represents an iSCSI session which is a logical connection between an
/// initiator and target. A session may have multiple TCP connections
/// (Multi-Connection per Session - MC/S) for increased performance and
/// redundancy.
#[derive(Debug)]
pub struct Session {
    /// Negotiated by the leading connection and inherited by every CID.
    pub(super) erl1: bool,
    /// Target Session Identifying Handle - assigned by target during login
    /// Handle assigned by the target to this session.
    pub tsih: Tsih,
    /// Initiator Session ID - 6 bytes identifying the session from initiator
    /// side
    /// Identifier selected by the initiator for this session.
    pub isid: Isid,
    /// Name of the target this session is connected to
    pub target_name: Arc<str>,
    /// Map of connection ID to connection objects within this session
    pub conns: DashMap<Cid, Arc<Connection>>,

    /// Serialize resets against command submission, never against Data-Out or
    /// response reads.
    pub(super) submission: Arc<tokio::sync::RwLock<()>>,
    /// CmdSN generator for numbered commands (incremented on every
    /// non-immediate command). Ensures proper command ordering.
    pub(super) cmd_sn: Arc<AtomicU32>,
    /// ITT (Initiator Task Tag) generator - unique within a session.
    /// Used to match requests with responses.
    pub(super) itt_gen: Arc<IttGen>,
    pub(super) cancel: CancellationToken,
    pub(super) max_connection_recovery_attempts: usize,
}

/// Injected session/connection state used to build a state-machine context.
#[derive(Clone)]
pub struct ExecuteEnv {
    pub conn: Arc<ClientConnection>,
    pub itt_gen: Arc<IttGen>,
    pub cmd_sn: Arc<AtomicU32>,
    pub exp_stat_sn: Arc<AtomicU32>,
}

impl Session {
    fn connection(&self, cid: Cid) -> Result<Arc<Connection>> {
        self.conns
            .get(&cid)
            .map(|c| c.clone())
            .with_context(|| format!("CID={cid} not found in TSIH={}", self.tsih))
    }
}
