//! Route responses by task tag and unregister requests on drop.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};

#[path = "request_token.rs"]
mod request_token;
use anyhow::{Context, Result, bail, ensure};
use dashmap::{DashMap, mapref::entry::Entry};
use request_token::RequestToken;
use tokio::sync::mpsc;

use crate::{
    client::transport::RawPdu,
    models::identifiers::{CmdSn, Itt, Lun},
};

/// A successful ABORT TASK or LOGICAL UNIT RESET concluded this command.
#[derive(Debug, thiserror::Error)]
#[error("SCSI task {itt} aborted")]
pub struct TaskAborted {
    pub itt: Itt,
}

#[derive(Debug)]
struct Route {
    token: RequestToken,
    sender: mpsc::Sender<RawPdu>,
    task: Option<(Lun, CmdSn)>,
}

/// Identity of a sent, non-immediate SCSI command on this connection.
pub(in crate::client) struct TaskRef {
    pub lun: Lun,
    pub cmd_sn: CmdSn,
    itt: Itt,
    token: RequestToken,
}

// Limit retained channel storage per connection, independent of peak queue
// depth.
const MAX_IDLE: usize = 32;

#[derive(Debug)]
struct ResponseQueue {
    token: RequestToken,
    sender: mpsc::Sender<RawPdu>,
    receiver: mpsc::Receiver<RawPdu>,
}

/// The only receiver for one exchange. The token does not keep a
/// connection or a response channel alive after shutdown.
#[derive(Debug)]
#[must_use = "dropping the request unregisters its ITT"]
pub(crate) struct PendingRequest {
    token: RequestToken,
    itt: Itt,
    receiver: Option<mpsc::Receiver<RawPdu>>,
    received: bool,
    registry: Weak<PendingRequests>,
}

impl PendingRequest {
    /// Only expose the task for abort after the command has reached the socket.
    pub(in crate::client) fn mark_sent(&self, lun: Lun, cmd_sn: CmdSn) {
        if let Some(registry) = self.registry.upgrade()
            && let Some(mut route) = registry.senders.get_mut(&self.itt)
            && route.token.matches(&self.token)
        {
            route.task = Some((lun, cmd_sn));
        }
    }

    pub(in crate::client) async fn recv(&mut self) -> Result<RawPdu> {
        // A cancelled receive may leave a task waker in the channel.
        self.received = false;
        match self.receiver.as_mut().expect("live request").recv().await {
            Some(pdu) => {
                self.received = true;
                Ok(pdu)
            },
            None if self.token.aborted() => Err(TaskAborted { itt: self.itt }.into()),
            None => bail!("connection closed before response"),
        }
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        // Remove first so no new delivery or abort can acquire this route.
        let Some((_, route)) = registry
            .senders
            .remove_if(&self.itt, |_, route| route.token.matches(&self.token))
        else {
            return;
        };
        if !self.received || route.sender.strong_count() != 1 || !route.token.reusable() {
            return;
        }
        let Some(receiver) = self.receiver.take() else {
            return;
        };
        if !receiver.is_empty() {
            return;
        }
        if let Ok(mut idle) = registry.idle.try_lock()
            && idle.len() < MAX_IDLE
        {
            idle.push(ResponseQueue {
                token: route.token,
                sender: route.sender,
                receiver,
            });
        }
    }
}

#[derive(Debug)]
pub(in crate::client) struct PendingRequests {
    senders: DashMap<Itt, Route>,
    idle: Mutex<Vec<ResponseQueue>>,
    response_queue_capacity: usize,
}

impl PendingRequests {
    pub(in crate::client) fn new(response_queue_capacity: usize) -> Self {
        debug_assert!(response_queue_capacity > 0);
        Self {
            senders: DashMap::new(),
            idle: Mutex::default(),
            response_queue_capacity,
        }
    }

    pub(in crate::client) fn register(
        self: &Arc<Self>,
        itt: Itt,
    ) -> Result<PendingRequest> {
        ensure!(
            itt.get() != Itt::RESERVED,
            "reserved ITT cannot expect a response"
        );
        let entry = match self.senders.entry(itt) {
            Entry::Occupied(_) => bail!("request already pending for itt={itt}"),
            Entry::Vacant(entry) => entry,
        };
        let ResponseQueue {
            token,
            sender,
            receiver,
        } = self
            .idle
            .try_lock()
            .ok()
            .and_then(|mut idle| idle.pop())
            .unwrap_or_else(|| {
                let (sender, receiver) = mpsc::channel(self.response_queue_capacity);
                ResponseQueue {
                    token: RequestToken::default(),
                    sender,
                    receiver,
                }
            });
        entry.insert(Route {
            token: token.clone(),
            sender,
            task: None,
        });
        Ok(PendingRequest {
            token,
            itt,
            receiver: Some(receiver),
            received: false,
            registry: Arc::downgrade(self),
        })
    }

    pub(in crate::client) fn task(&self, itt: Itt) -> Result<TaskRef> {
        let route = self
            .senders
            .get(&itt)
            .context("task is not pending on this connection")?;
        let (lun, cmd_sn) = route.task.context("ITT is not a sent SCSI command")?;
        Ok(TaskRef {
            lun,
            cmd_sn,
            itt,
            token: route.token.clone(),
        })
    }

    /// Called under the session submission gate. Keep queued replies readable.
    pub(in crate::client) fn complete_reset(&self, lun: Lun) {
        self.senders.retain(|_, route| {
            if route.task.is_some_and(|(task_lun, _)| task_lun == lun) {
                route.token.abort();
                return false;
            }
            true
        });
    }

    /// Close only the original route. Already queued responses can still be
    /// read.
    pub(in crate::client) fn complete_abort(&self, task: TaskRef) {
        if let Some((_, route)) = self
            .senders
            .remove_if(&task.itt, |_, route| route.token.matches(&task.token))
        {
            // Publish the reason before dropping the sender and waking the receiver.
            route.token.abort();
        }
    }

    pub(in crate::client) async fn deliver(&self, itt: Itt, pdu: RawPdu) -> Result<()> {
        // Release the shard lock before waiting for queue space.
        let sender = self
            .senders
            .get(&itt)
            .map(|entry| entry.sender.clone())
            .with_context(|| format!("no pending request for itt={itt}"))?;
        sender
            .send(pdu)
            .await
            .map_err(|_| anyhow::anyhow!("response receiver dropped for itt={itt}"))
    }

    pub(in crate::client) fn is_drained(&self) -> bool {
        self.senders.is_empty()
    }

    pub(in crate::client) fn inflight_count(&self) -> usize {
        self.senders.len()
    }

    pub(in crate::client) fn inflight_tags(&self) -> Vec<Itt> {
        let mut tags = self
            .senders
            .iter()
            .map(|entry| *entry.key())
            .collect::<Vec<_>>();
        tags.sort_unstable();
        tags
    }

    pub(in crate::client) fn abort_all(&self) {
        self.senders.clear();
    }
}
