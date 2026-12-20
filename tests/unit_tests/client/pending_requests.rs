// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    sync::Arc,
    task::{Context, Waker},
};

use anyhow::Result;
use bytes::Bytes;

use crate::{
    client::{exchange::PendingRequests, transport::RawPdu},
    models::{common::HEADER_LEN, identifiers::Itt},
};

fn response(value: u8) -> RawPdu {
    RawPdu {
        header: [0; HEADER_LEN],
        payload: Bytes::from(vec![value]),
    }
}

#[tokio::test]
async fn login_can_reuse_itt_as_soon_as_the_previous_step_returns() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    for step in 1..=4 {
        let mut request = registry.register(itt)?;
        registry.deliver(itt, response(step)).await?;
        assert_eq!(request.recv().await?.payload[0], step);
        assert!(registry.register(itt).is_err());
    }
    assert!(registry.is_drained());
    Ok(())
}

#[tokio::test]
async fn duplicate_registration_preserves_the_original_receiver() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let mut request = registry.register(itt)?;
    assert!(registry.register(itt).is_err());
    assert!(registry.register(Itt::RESERVED.into()).is_err());
    assert_eq!(registry.inflight_tags(), [itt]);
    registry.deliver(itt, response(1)).await?;
    assert_eq!(request.recv().await?.payload[0], 1);
    Ok(())
}

#[tokio::test]
async fn full_queue_preserves_order_until_the_owner_finishes() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let mut request = registry.register(itt)?;
    registry.deliver(itt, response(1)).await?;
    let mut next = std::pin::pin!(registry.deliver(itt, response(2)));
    assert!(
        next.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(!registry.is_drained());
    assert_eq!(request.recv().await?.payload[0], 1);
    next.await?;
    assert_eq!(request.recv().await?.payload[0], 2);
    drop(request);
    assert!(registry.is_drained());
    Ok(())
}

#[tokio::test]
async fn stale_owner_cannot_remove_a_replacement_with_the_same_itt() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let old = registry.register(itt)?;
    registry.deliver(itt, response(1)).await?;
    // Keep an old sender alive across abort to exercise the channel identity check.
    let mut blocked = std::pin::pin!(registry.deliver(itt, response(2)));
    assert!(
        blocked
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    registry.abort_all();
    let mut new = registry.register(itt)?;
    drop(old);
    assert!(blocked.await.is_err());
    registry.deliver(itt, response(3)).await?;
    assert_eq!(new.recv().await?.payload[0], 3);
    Ok(())
}

#[tokio::test]
async fn cancelling_a_waiting_task_releases_its_registration() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let mut request = registry.register(Itt::default())?;
    {
        let mut wait = std::pin::pin!(async move { request.recv().await });
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert!(registry.is_drained());
    Ok(())
}

#[tokio::test]
async fn shutdown_wakes_active_requests() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let mut first = registry.register(1.into())?;
    let mut second = registry.register(2.into())?;
    registry.abort_all();
    assert!(first.recv().await.is_err());
    assert!(second.recv().await.is_err());
    let mut last = registry.register(3.into())?;
    drop(registry);
    assert!(last.recv().await.is_err());
    Ok(())
}

#[tokio::test]
async fn exchange_rejects_a_second_command_without_losing_the_first() -> Result<()> {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };
    use tokio_util::sync::CancellationToken;

    use crate::{
        cfg::config::Config,
        client::{Exchange, connection::ClientConnection},
        models::{
            data_fromat::PduRequest,
            nop::{request::NopOutRequest, response::NopInResponse},
        },
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    let conn = ClientConnection::connect(cfg, CancellationToken::new()).await?;
    let (mut peer, _) = listener.accept().await?;
    let mut io = Exchange::default();
    let nop = |tag: u32| {
        let mut header = [0; HEADER_LEN];
        header[0] = 0x40;
        header[1] = 0x80;
        header[16..20].copy_from_slice(&tag.to_be_bytes());
        header[20..24].fill(0xff);
        PduRequest::<NopOutRequest>::new_request(header, &conn.cfg)
    };
    io.start(&conn, 1.into(), nop(1)).await?;
    assert!(io.start(&conn, 2.into(), nop(2)).await.is_err());
    let mut response = [0; HEADER_LEN];
    peer.read_exact(&mut response).await?;
    response[0] = 0x20;
    peer.write_all(&response).await?;
    let reply = timeout(Duration::from_secs(2), io.recv::<NopInResponse>()).await??;
    assert_eq!(&reply.header_buf[16..20], &1u32.to_be_bytes());
    drop(io);
    conn.graceful_quiesce(Duration::ZERO).await?;
    conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn stale_abort_cannot_unregister_a_new_command() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let mut first = registry.register(itt)?;
    assert!(registry.task(itt).is_err());
    first.mark_sent(0.into(), 17.into());
    let task = registry.task(itt)?;
    registry.deliver(itt, response(0)).await?;
    first.recv().await?;
    drop(first);
    let mut second = registry.register(itt)?;
    second.mark_sent(0.into(), 18.into());
    registry.complete_abort(task);
    registry.deliver(itt, response(1)).await?;
    assert_eq!(second.recv().await?.payload[0], 1);
    Ok(())
}

#[tokio::test]
async fn recycled_queue_never_leaks_replies_or_task_state() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(2));
    let itt = Itt::default();
    for step in 0..96 {
        let mut request = registry.register(itt)?;
        assert!(registry.task(itt).is_err());
        request.mark_sent(0.into(), 17.into());
        registry.deliver(itt, response(step)).await?;
        assert_eq!(request.recv().await?.payload[0], step);
        if step == 40 {
            registry.deliver(itt, response(255)).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn dropping_a_busy_route_releases_the_blocked_sender() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let mut old = registry.register(itt)?;
    registry.deliver(itt, response(1)).await?;
    old.recv().await?;
    registry.deliver(itt, response(2)).await?;
    let mut blocked = std::pin::pin!(registry.deliver(itt, response(3)));
    assert!(
        blocked
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(old);
    let mut new = registry.register(itt)?;
    assert!(blocked.await.is_err());
    registry.deliver(itt, response(4)).await?;
    assert_eq!(new.recv().await?.payload[0], 4);
    Ok(())
}
