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
        header_verified: false,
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
    let mut first = registry.register_scsi(itt, 0.into(), 17.into())?;
    assert!(registry.task(itt).is_err());
    first.mark_sent();
    let task = registry.task(itt)?;
    registry.deliver(itt, response(0)).await?;
    first.recv().await?;
    drop(first);
    let mut second = registry.register_scsi(itt, 0.into(), 18.into())?;
    second.mark_sent();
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
        let mut request = registry.register_scsi(itt, 0.into(), 17.into())?;
        assert!(registry.task(itt).is_err());
        request.mark_sent();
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

#[tokio::test]
async fn overlapping_generations_keep_distinct_routes_across_reset() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let old = Itt::from(1);
    let new = Itt::from(257);
    let mut first = registry.register_scsi(old, 0.into(), 17.into())?;
    let mut second = registry.register_scsi(new, 1.into(), 18.into())?;
    first.mark_sent();
    second.mark_sent();
    assert!(registry.register(old).is_err());
    assert_eq!(registry.inflight_count(), 2);
    registry.complete_reset(0.into());
    assert!(first.recv().await.is_err());
    assert!(registry.deliver(old, response(1)).await.is_err());
    assert_eq!(registry.inflight_tags(), [new]);
    registry.deliver(new, response(2)).await?;
    assert_eq!(second.recv().await?.payload[0], 2);
    drop(second);
    assert!(registry.is_drained());
    Ok(())
}

#[test]
fn concurrent_registration_has_one_winner_per_generation() {
    let registry = Arc::new(PendingRequests::new(1));
    let start = std::sync::Barrier::new(8);
    let requests = std::thread::scope(|scope| {
        let handles = (0..8)
            .map(|i| {
                let start = &start;
                let registry = &registry;
                let itt = Itt::from((i % 2) * 256u32);
                scope.spawn(move || {
                    start.wait();
                    registry.register(itt)
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .filter_map(|h| h.join().expect("registration worker").ok())
            .collect::<Vec<_>>()
    });
    assert_eq!(requests.len(), 2);
    assert_eq!(registry.inflight_tags(), [0.into(), 256.into()]);
    drop(requests);
    assert!(registry.is_drained());
}

#[test]
fn racing_slot_removals_preserve_the_surviving_generation() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let survivor = registry.register(0.into())?;
    let start = std::sync::Barrier::new(4);
    let requests = (1..=4u32)
        .map(|generation| registry.register((generation * 256).into()))
        .collect::<Result<Vec<_>>>()?;
    std::thread::scope(|scope| {
        for request in requests {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                drop(request);
            });
        }
    });
    assert_eq!(registry.inflight_count(), 1);
    assert_eq!(registry.inflight_tags(), [Itt::default()]);
    drop(survivor);
    assert!(registry.is_drained());
    Ok(())
}

#[tokio::test]
async fn recycled_route_invalidates_previous_route_key_even_with_same_itt() -> Result<()>
{
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let mut first = registry.register(itt)?;
    let old_key = first.key();
    registry.deliver(itt, response(1)).await?;
    first.recv().await?;
    drop(first);
    for _ in 0..64 {
        let mut next = registry.register(itt)?;
        assert_ne!(old_key, next.key());
        registry.deliver(itt, response(2)).await?;
        assert_eq!(next.recv().await?.payload[0], 2);
    }
    Ok(())
}

#[tokio::test]
async fn reusing_a_hole_preserves_later_keys_and_rejects_stale_abort() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let first = registry.register_scsi(itt, 0.into(), 1.into())?;
    first.mark_sent();
    let old = registry.task(itt)?;
    let later = registry.register_scsi(256.into(), 0.into(), 2.into())?;
    later.mark_sent();
    let active = registry.task(256.into())?;
    drop(first);
    let mut replacement = registry.register(itt)?;
    registry.complete_abort(old);
    registry.complete_abort(active);
    assert_eq!(registry.inflight_tags(), [itt]);
    registry.deliver(itt, response(7)).await?;
    assert_eq!(replacement.recv().await?.payload[0], 7);
    drop(replacement);
    drop(later);
    assert!(registry.is_drained());
    Ok(())
}

#[tokio::test]
async fn direct_lookup_uses_all_four_bytes_and_preserves_siblings() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let tags = [0u32, 1 << 24, 1 << 16, 1 << 8, 1, u32::MAX - 1];
    let mut active = Vec::new();
    for tag in tags {
        let itt = Itt::from(tag);
        active.push((itt, registry.register(itt)?));
        assert!(registry.register(itt).is_err());
    }
    assert!(
        registry
            .deliver((2 << 24).into(), response(99))
            .await
            .is_err()
    );
    for (i, (itt, _)) in active.iter().enumerate() {
        registry.deliver(*itt, response(i as u8)).await?;
    }
    for (i, (_, request)) in active.iter_mut().enumerate() {
        assert_eq!(request.recv().await?.payload[0], i as u8);
    }
    while !active.is_empty() {
        let (tag, request) = active.swap_remove(0);
        drop(request);
        assert!(registry.deliver(tag, response(0)).await.is_err());
        assert_eq!(registry.inflight_count(), active.len());
        for (itt, request) in &mut active {
            registry.deliver(*itt, response(42)).await?;
            assert_eq!(request.recv().await?.payload[0], 42);
        }
    }
    assert!(registry.is_drained());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_slot_queue_wakes_both_sides_in_order() -> Result<()> {
    let registry = Arc::new(PendingRequests::new(1));
    let itt = Itt::default();
    let mut request = registry.register(itt)?;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let producer = tokio::spawn(async move {
            for i in 0..4096 {
                registry.deliver(itt, response(i as u8)).await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        for i in 0..4096 {
            assert_eq!(request.recv().await?.payload[0], i as u8);
        }
        producer.await?
    })
    .await?
}
