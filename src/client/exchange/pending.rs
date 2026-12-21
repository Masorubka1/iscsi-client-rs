//! Route responses by task tag and unregister requests on drop.
//!
//! Every in-flight request owns one [`Route`] in the [`Routes`] table. The
//! read loop looks a route up by ITT and pushes reply PDUs into its bounded
//! queue. The matching [`PendingRequest`] is the only consumer of that queue.
//!
//! When a request completes cleanly its route and queue are parked in an idle
//! pool and reused by the next registration, so the hot path allocates
//! nothing.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

// `request_token` takes `Arc`, `AtomicBool` and `Ordering` from this module so
// the Loom model (`tests/_loom_entry.rs`) can compile it with instrumented
// types.
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};

mod request_token;
mod routes;

use anyhow::{Context, Result, anyhow, bail, ensure};
use request_token::RequestToken;
use routes::{Node, RouteKey, Routes};

use super::responses::{self, Receiver, Sender, TrySendError};
use crate::{
    client::{recycle::RecyclePool, transport::RawPdu},
    models::identifiers::{CmdSn, Itt, Lun},
};

/// A successful ABORT TASK or LOGICAL UNIT RESET concluded this command.
#[derive(Debug, thiserror::Error)]
#[error("SCSI task {itt} aborted")]
pub struct TaskAborted {
    pub itt: Itt,
}

/// The `(LUN, CmdSN)` identity of a numbered SCSI command, needed to address
/// it in task management requests.
type ScsiTask = (Lun, CmdSn);

/// Delivery endpoint for one registration, stored in the routing table.
#[derive(Debug)]
struct Route {
    key: RouteKey,
    token: RequestToken,
    sender: Sender,
    /// Set only for numbered SCSI commands.
    task: Option<ScsiTask>,
}

impl Route {
    /// A command becomes abortable only after it has reached the socket.
    fn sent_task(&self) -> Option<ScsiTask> {
        self.task.filter(|_| self.token.sent())
    }
}

/// Identity of a sent, non-immediate SCSI command on this connection.
pub(in crate::client) struct TaskRef {
    pub lun: Lun,
    pub cmd_sn: CmdSn,
    key: RouteKey,
    token: RequestToken,
}

/// All recycled queues have the same capacity, so they share one pool key.
const RESPONSE_QUEUE_KEY: u32 = 1;

/// A route (wrapped in its routing-table leaf) together with the receiving end
/// of its queue. This is the unit that is parked in the idle pool.
#[derive(Debug)]
struct ResponseQueue {
    leaf: Arc<Node>,
    receiver: Receiver,
}

impl ResponseQueue {
    fn new(capacity: usize, key: RouteKey, task: Option<ScsiTask>) -> Self {
        let (sender, receiver) = responses::channel(capacity);
        let route = Route {
            key,
            token: RequestToken::default(),
            sender,
            task,
        };
        Self {
            leaf: Arc::new(Node::Leaf(Arc::new(route))),
            receiver,
        }
    }

    /// Exclusive access to the route, available only while no routing-table
    /// snapshot or blocked delivery still references it.
    fn route_mut(leaf: &mut Arc<Node>) -> Option<&mut Route> {
        match Arc::get_mut(leaf)? {
            Node::Leaf(route) => Arc::get_mut(route),
            Node::Page(_) => None,
        }
    }
}

/// The only receiver for one exchange. The token does not keep a
/// connection or a response channel alive after shutdown.
#[derive(Debug)]
#[must_use = "dropping the request unregisters its ITT"]
pub(crate) struct PendingRequest {
    key: RouteKey,
    token: RequestToken,
    itt: Itt,
    receiver: Option<Receiver>,
    /// The last `recv` returned a PDU, i.e. it was not cancelled mid-wait.
    received: bool,
    registry: Weak<PendingRequests>,
}

impl PendingRequest {
    #[cfg(test)]
    pub(in crate::client) fn key(&self) -> impl Copy + Eq + std::fmt::Debug + use<> {
        self.key
    }

    /// Only expose the task for abort after the command has reached the socket.
    pub(in crate::client) fn mark_sent(&self) {
        self.token.mark_sent();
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

    /// Hand the route and queue back for reuse if nobody else can still touch
    /// them. Otherwise they are simply dropped.
    fn recycle(&mut self, registry: &PendingRequests, mut leaf: Arc<Node>) {
        // A cancelled receive may have left a stale waker behind.
        if !self.received {
            return;
        }
        // A blocked delivery still owns a clone of the route. Once the route
        // is exclusive, no sender can enqueue a late reply between the empty
        // check and reuse.
        let exclusive = ResponseQueue::route_mut(&mut leaf)
            .is_some_and(|route| route.token.reusable());
        if !exclusive {
            return;
        }
        if let Some(receiver) = self.receiver.take_if(|rx| rx.is_empty()) {
            registry
                .idle
                .put(RESPONSE_QUEUE_KEY, ResponseQueue { leaf, receiver });
        }
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        // Unlink even cancelled requests so the ITT can be reused.
        if let Some(leaf) = registry.routes.remove(self.key, &self.token) {
            self.recycle(&registry, leaf);
        }
    }
}

/// Per-connection table of requests waiting for a response.
#[derive(Debug)]
pub(in crate::client) struct PendingRequests {
    routes: Routes,
    idle: RecyclePool<ResponseQueue>,
    response_queue_capacity: usize,
}

impl PendingRequests {
    pub(in crate::client) fn new(response_queue_capacity: usize) -> Self {
        debug_assert!(response_queue_capacity > 0);
        Self {
            routes: Routes::default(),
            idle: RecyclePool::default(),
            response_queue_capacity,
        }
    }

    /// Register a request that is not a numbered SCSI command.
    pub(in crate::client) fn register(
        self: &Arc<Self>,
        itt: Itt,
    ) -> Result<PendingRequest> {
        self.register_route(itt, None)
    }

    /// Register a numbered SCSI command so task management can address it.
    pub(in crate::client) fn register_scsi(
        self: &Arc<Self>,
        itt: Itt,
        lun: Lun,
        cmd_sn: CmdSn,
    ) -> Result<PendingRequest> {
        self.register_route(itt, Some((lun, cmd_sn)))
    }

    fn register_route(
        self: &Arc<Self>,
        itt: Itt,
        task: Option<ScsiTask>,
    ) -> Result<PendingRequest> {
        ensure!(
            itt.get() != Itt::RESERVED,
            "reserved ITT cannot expect a response"
        );
        let key = self.routes.key(itt);
        let ResponseQueue { mut leaf, receiver } =
            self.idle.take(RESPONSE_QUEUE_KEY).unwrap_or_else(|| {
                ResponseQueue::new(self.response_queue_capacity, key, task)
            });

        // Both fresh and recycled queues are exclusively owned at this point.
        let route = ResponseQueue::route_mut(&mut leaf).expect("unshared idle route");
        route.key = key;
        route.task = task;
        route.token.reset();
        let token = route.token.clone();

        self.routes.insert(leaf)?;
        Ok(PendingRequest {
            key,
            token,
            itt,
            receiver: Some(receiver),
            received: false,
            registry: Arc::downgrade(self),
        })
    }

    /// Look up a sent SCSI command for ABORT TASK.
    pub(in crate::client) fn task(&self, itt: Itt) -> Result<TaskRef> {
        self.routes
            .with(itt, |key, route| {
                let (lun, cmd_sn) = route
                    .sent_task()
                    .context("ITT is not a sent SCSI command")?;
                Ok(TaskRef {
                    lun,
                    cmd_sn,
                    key,
                    token: route.token.clone(),
                })
            })
            .context("task is not pending on this connection")?
    }

    /// Abort every sent command on `lun` after a successful LOGICAL UNIT RESET.
    /// Called under the session submission gate. Keep queued replies readable.
    pub(in crate::client) fn complete_reset(&self, lun: Lun) {
        self.routes.visit(|key, route| {
            if route
                .sent_task()
                .is_some_and(|(task_lun, _)| task_lun == lun)
            {
                self.abort(key, &route.token);
            }
        });
    }

    /// Abort one command after a successful ABORT TASK.
    pub(in crate::client) fn complete_abort(&self, task: TaskRef) {
        self.abort(task.key, &task.token);
    }

    /// Unlink the route so its receiver observes closure as [`TaskAborted`].
    fn abort(&self, key: RouteKey, token: &RequestToken) {
        if let Some(removed) = self.routes.remove(key, token) {
            token.abort();
            drop(removed);
        }
    }

    /// Push a reply to the request registered under `itt`.
    pub(in crate::client) async fn deliver(&self, itt: Itt, pdu: RawPdu) -> Result<()> {
        let receiver_dropped = || anyhow!("response receiver dropped for itt={itt}");

        // Fast path: enqueue while borrowing the routing-table snapshot.
        // Only a full queue needs to keep the route alive across an await;
        // the clone stays valid even if the ITT is reused meanwhile.
        let blocked = self
            .routes
            .with(itt, |_, route| match route.sender.try_send(pdu) {
                Ok(()) => Ok(None),
                Err(TrySendError::Closed) => Err(receiver_dropped()),
                Err(TrySendError::Full(pdu)) => Ok(Some((Arc::clone(route), pdu))),
            })
            .with_context(|| format!("no pending request for itt={itt}"))??;

        let Some((route, pdu)) = blocked else {
            return Ok(());
        };
        route
            .sender
            .send(pdu)
            .await
            .map_err(|()| receiver_dropped())
    }

    pub(in crate::client) fn is_drained(&self) -> bool {
        self.inflight_count() == 0
    }

    pub(in crate::client) fn inflight_count(&self) -> usize {
        self.routes.len()
    }

    pub(in crate::client) fn inflight_tags(&self) -> Vec<Itt> {
        let mut tags = Vec::with_capacity(self.inflight_count());
        self.routes.visit(|key, _| tags.push(key.index));
        tags.sort_unstable();
        tags
    }

    /// Unlink every route; receivers then observe a closed connection.
    pub(in crate::client) fn abort_all(&self) {
        self.routes.clear();
    }
}
