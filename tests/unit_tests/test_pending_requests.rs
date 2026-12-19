// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    sync::Arc,
    task::{Context, Wake, Waker},
};

use anyhow::Result;
use bytes::Bytes;

use super::{common::RawPdu, pending_requests::PendingRequests};
use crate::models::{common::HEADER_LEN, identifiers::Itt};

struct NextLoginStep(Arc<PendingRequests>);

impl Wake for NextLoginStep {
    fn wake(self: Arc<Self>) {
        // Model another worker starting the next login step before send returns.
        self.0.register(Itt::default());
    }
}

fn response(value: u8) -> RawPdu {
    RawPdu {
        header: [0; HEADER_LEN],
        payload: Bytes::from(vec![value]),
    }
}

#[tokio::test]
async fn final_response_allows_immediate_itt_reuse() -> Result<()> {
    let pending = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    pending.register(itt);
    let mut first = pending.take_receiver(itt)?;
    let waker = Waker::from(Arc::new(NextLoginStep(pending.clone())));
    assert!(
        first
            .poll_recv(&mut Context::from_waker(&waker))
            .is_pending()
    );

    pending.deliver(itt, response(1), true).await?;
    assert_eq!(first.try_recv()?.payload[0], 1);
    let mut second = pending.take_receiver(itt)?;
    pending.deliver(itt, response(2), true).await?;
    assert_eq!(second.try_recv()?.payload[0], 2);
    assert!(pending.is_drained());
    Ok(())
}

#[tokio::test]
async fn final_response_waits_for_queue_space_before_retiring_itt() -> Result<()> {
    let pending = PendingRequests::new(1);
    let itt = Itt::default();
    pending.register(itt);
    pending.deliver(itt, response(1), false).await?;
    let mut last = std::pin::pin!(pending.deliver(itt, response(2), true));
    assert!(
        std::future::Future::poll(last.as_mut(), &mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(!pending.is_drained());

    let mut receiver = pending.take_receiver(itt)?;
    assert_eq!(receiver.try_recv()?.payload[0], 1);
    last.await?;
    assert_eq!(receiver.try_recv()?.payload[0], 2);
    assert!(pending.is_drained());
    Ok(())
}
