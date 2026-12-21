// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{Arc, atomic::AtomicU32};

use anyhow::{Context, Result};
use crossbeam_skiplist::SkipMap;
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
///
/// It also bundles everything a command needs, so a state machine holds one
/// `Arc<Connection>` instead of cloning each counter per command.
#[derive(Debug)]
pub struct Connection {
    /// Connection ID, unique within the session.
    pub cid: Cid,
    /// Reference to the underlying client connection handling TCP communication
    pub conn: Arc<ClientConnection>,
    /// The session's CmdSN counter, shared by all of its connections.
    pub cmd_sn: Arc<AtomicU32>,
    /// Next Expected StatSN (ACK). Bumped when we accept a reply from target.
    /// Used to track the sequence of status responses from the target.
    pub exp_stat_sn: Arc<AtomicU32>,
    /// Tags leased from the session generator, so commands on different
    /// connections do not contend on one counter.
    pub itt_gen: Arc<IttGen>,
}

impl Connection {
    /// A connection outside any session, for driving state machines directly.
    pub fn detached(
        conn: Arc<ClientConnection>,
        cmd_sn: u32,
        exp_stat_sn: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            cid: Cid::ZERO,
            conn,
            cmd_sn: Arc::new(AtomicU32::new(cmd_sn)),
            exp_stat_sn: Arc::new(AtomicU32::new(exp_stat_sn)),
            itt_gen: Arc::default(),
        })
    }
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
    pub(in crate::client) erl1: bool,
    /// Target Session Identifying Handle, assigned by the target at login.
    pub tsih: Tsih,
    /// Initiator Session ID, the 6-byte identifier chosen by the initiator.
    pub isid: Isid,
    /// Name of the target this session is connected to
    pub target_name: Arc<str>,
    /// Map of connection ID to connection objects within this session
    pub conns: SkipMap<Cid, Arc<Connection>>,

    /// Reserve a CID during binding without exposing a half-ready connection.
    pub(in crate::client) attaching: SkipMap<Cid, Arc<Connection>>,

    /// Serialize resets against command submission, never against Data-Out or
    /// response reads.
    pub(in crate::client) submission: Arc<super::admission::Admission>,
    /// CmdSN generator for numbered commands (incremented on every
    /// non-immediate command). Ensures proper command ordering.
    pub(in crate::client) cmd_sn: Arc<AtomicU32>,
    /// ITT (Initiator Task Tag) generator - unique within a session.
    /// Used to match requests with responses.
    pub(in crate::client) itt_gen: Arc<IttGen>,
    pub(in crate::client) cancel: CancellationToken,
    pub(in crate::client) max_connection_recovery_attempts: usize,
}

/// Injected session/connection state used to build a state-machine context.
#[derive(Clone)]
pub struct ExecuteEnv {
    pub link: Arc<Connection>,
}

impl Session {
    pub(super) fn connection(&self, cid: Cid) -> Result<Arc<Connection>> {
        self.conns
            .get(&cid)
            .map(|entry| Arc::clone(entry.value()))
            .with_context(|| format!("CID={cid} not found in TSIH={}", self.tsih))
    }
}
