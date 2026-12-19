//! Route responses by task tag and unregister requests on drop.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{Arc, Weak};

use anyhow::{Context, Result, bail, ensure};
use dashmap::{DashMap, mapref::entry::Entry};
use tokio::sync::mpsc;

use crate::{client::transport::RawPdu, models::identifiers::Itt};

/// The only receiver for one exchange. Neither weak reference keeps a
/// connection or a response channel alive after shutdown.
#[derive(Debug)]
#[must_use = "dropping the request unregisters its ITT"]
pub(crate) struct PendingRequest {
    itt: Itt,
    receiver: mpsc::Receiver<RawPdu>,
    sender: mpsc::WeakSender<RawPdu>,
    registry: Weak<PendingRequests>,
}

impl PendingRequest {
    pub(in crate::client) async fn recv(&mut self) -> Result<RawPdu> {
        self.receiver
            .recv()
            .await
            .context("connection closed before response")
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if let (Some(registry), Some(sender)) =
            (self.registry.upgrade(), self.sender.upgrade())
        {
            // An old handle must never unregister a replacement after abort_all.
            registry
                .senders
                .remove_if(&self.itt, |_, tx| tx.same_channel(&sender));
        }
    }
}

#[derive(Debug)]
pub(in crate::client) struct PendingRequests {
    senders: DashMap<Itt, mpsc::Sender<RawPdu>>,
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
        entry.insert(tx);
        Ok(PendingRequest {
            itt,
            receiver,
            sender,
            registry: Arc::downgrade(self),
        })
    }

    pub(in crate::client) async fn deliver(&self, itt: Itt, pdu: RawPdu) -> Result<()> {
        // Release the shard lock before waiting for queue space.
        let sender = self
            .senders
            .get(&itt)
            .map(|entry| entry.clone())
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
