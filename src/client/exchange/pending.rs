//! Route responses by task tag and unregister requests on drop.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, bail, ensure};
use dashmap::{DashMap, mapref::entry::Entry};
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
    aborted: Arc<AtomicBool>,
    sender: mpsc::Sender<RawPdu>,
    task: Option<(Lun, CmdSn)>,
}

impl Route {
    fn matches(&self, sender: &mpsc::WeakSender<RawPdu>) -> bool {
        sender
            .upgrade()
            .is_some_and(|tx| self.sender.same_channel(&tx))
    }
}

/// Identity of a sent, non-immediate SCSI command on this connection.
pub(in crate::client) struct TaskRef {
    pub lun: Lun,
    pub cmd_sn: CmdSn,
    itt: Itt,
    sender: mpsc::WeakSender<RawPdu>,
}

/// The only receiver for one exchange. Neither weak reference keeps a
/// connection or a response channel alive after shutdown.
#[derive(Debug)]
#[must_use = "dropping the request unregisters its ITT"]
pub(crate) struct PendingRequest {
    aborted: Arc<AtomicBool>,
    itt: Itt,
    receiver: mpsc::Receiver<RawPdu>,
    sender: mpsc::WeakSender<RawPdu>,
    registry: Weak<PendingRequests>,
}

impl PendingRequest {
    /// Only expose the task for abort after the command has reached the socket.
    pub(in crate::client) fn mark_sent(&self, lun: Lun, cmd_sn: CmdSn) {
        if let Some(registry) = self.registry.upgrade()
            && let Some(mut route) = registry.senders.get_mut(&self.itt)
            && route.matches(&self.sender)
        {
            route.task = Some((lun, cmd_sn));
        }
    }

    pub(in crate::client) async fn recv(&mut self) -> Result<RawPdu> {
        match self.receiver.recv().await {
            Some(pdu) => Ok(pdu),
            None if self.aborted.load(Ordering::Relaxed) => {
                Err(TaskAborted { itt: self.itt }.into())
            },
            None => bail!("connection closed before response"),
        }
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            // An old handle must never unregister a replacement after abort_all.
            registry
                .senders
                .remove_if(&self.itt, |_, route| route.matches(&self.sender));
        }
    }
}

#[derive(Debug)]
pub(in crate::client) struct PendingRequests {
    senders: DashMap<Itt, Route>,
    response_queue_capacity: usize,
}

impl PendingRequests {
    pub(in crate::client) fn new(response_queue_capacity: usize) -> Self {
        debug_assert!(response_queue_capacity > 0);
        Self {
            senders: DashMap::new(),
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
        let (tx, receiver) = mpsc::channel(self.response_queue_capacity);
        let sender = tx.downgrade();
        let aborted = Arc::new(AtomicBool::new(false));
        entry.insert(Route {
            aborted: aborted.clone(),
            sender: tx,
            task: None,
        });
        Ok(PendingRequest {
            aborted,
            itt,
            receiver,
            sender,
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
            sender: route.sender.downgrade(),
        })
    }

    /// Called under the session submission gate. Keep queued replies readable.
    pub(in crate::client) fn complete_reset(&self, lun: Lun) {
        self.senders.retain(|_, route| {
            if route.task.is_some_and(|(task_lun, _)| task_lun == lun) {
                route.aborted.store(true, Ordering::Relaxed);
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
            .remove_if(&task.itt, |_, route| route.matches(&task.sender))
        {
            // Publish the reason before dropping the sender and waking the receiver.
            route.aborted.store(true, Ordering::Relaxed);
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
