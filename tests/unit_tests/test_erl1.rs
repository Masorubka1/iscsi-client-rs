// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{sync::atomic::Ordering, time::Duration};

use anyhow::{Context, Result};
use crc32c::crc32c;
use iscsi_client_rs::{
    cfg::config::Config,
    client::{client::ClientConnection, pool_sessions::Connection},
    models::{
        common::HEADER_LEN,
        identifiers::{IttGen, Lun},
        opcode::Opcode,
        parse::Pdu,
    },
    state_machine::{common::StateMachineCtx, read_states::ReadCtx},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const LUN: u64 = 1 << 48;
const TTT: u32 = 0x12345678;

async fn setup(level: u8) -> Result<(ReadCtx<'static>, TcpStream)> {
    setup_with(level, |_| {}).await
}

async fn setup_with(
    level: u8,
    configure: impl FnOnce(&mut Config),
) -> Result<(ReadCtx<'static>, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = Config::load_from_file("tests/configs/tgt/crc.yaml")?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    cfg.login.recovery.error_recovery_level = level;
    configure(&mut cfg);
    let conn = ClientConnection::connect(cfg, CancellationToken::new()).await?;
    let (peer, _) = listener.accept().await?;
    let mut cdb = [0; 16];
    iscsi_client_rs::control_block::read::build_read10(&mut cdb, 0, 2, 0, 0);
    let ctx = ReadCtx::new(
        Connection::detached(conn, 7, 11),
        Lun::new(LUN),
        &IttGen::new(42.into()),
        1024,
        cdb,
    );
    Ok((ctx, peer))
}

async fn header(peer: &mut TcpStream) -> Result<[u8; HEADER_LEN]> {
    let mut h = [0; HEADER_LEN];
    peer.read_exact(&mut h).await?;
    assert_eq!(peer.read_u32_le().await?, crc32c(&h));
    Ok(h)
}

fn frame(mut h: [u8; HEADER_LEN]) -> Vec<u8> {
    h[16..20].copy_from_slice(&42u32.to_be_bytes());
    h[24..28].copy_from_slice(&11u32.to_be_bytes());
    let mut bytes = h.to_vec();
    bytes.extend_from_slice(&crc32c(&h).to_le_bytes());
    bytes
}

fn data(sn: u32, flags: u8) -> Vec<u8> {
    let mut h = [0; HEADER_LEN];
    h[0] = 0x25;
    h[1] = flags;
    h[6] = 2;
    h[8..16].copy_from_slice(&LUN.to_be_bytes());
    h[20..24].copy_from_slice(&TTT.to_be_bytes());
    h[36..40].copy_from_slice(&sn.to_be_bytes());
    h[40..44].copy_from_slice(&(512 * sn).to_be_bytes());
    let mut bytes = frame(h);
    let payload = [sn as u8 + 1; 512];
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&crc32c(&payload).to_le_bytes());
    bytes
}

async fn check_recovery(corrupt: bool, separate: bool) -> Result<()> {
    let (mut ctx, mut peer) = setup(1).await?;
    let stat = ctx.link.exp_stat_sn.clone();
    let target = async {
        let request = header(&mut peer).await?;
        assert_eq!(&request[16..20], &42u32.to_be_bytes());
        let mut first = data(0, 0x80);
        if corrupt {
            first[HEADER_LEN + 4] ^= 1;
            peer.write_all(&first).await?;
        }
        let last = data(1, if separate { 0xc0 } else { 0xc1 });
        peer.write_all(&last).await?;
        peer.write_all(&last).await?;
        if separate {
            let mut rsp = [0; HEADER_LEN];
            rsp[..2].copy_from_slice(&[0x21, 0x80]);
            rsp[36..40].copy_from_slice(&2u32.to_be_bytes());
            peer.write_all(&frame(rsp)).await?;
        }
        let mut snack = header(&mut peer).await?;
        assert!(matches!(
            Pdu::from_bhs_bytes(&mut snack)?,
            Pdu::SnackRequest(_)
        ));
        assert_eq!(&snack[..2], &[0x10, 0x80]);
        assert_eq!(&snack[16..20], &request[16..20]);
        assert_eq!(&snack[20..24], &[255; 4]);
        assert_eq!(&snack[28..32], &11u32.to_be_bytes());
        assert_eq!(&snack[40..48], &1u64.to_be_bytes());
        assert!(
            timeout(Duration::from_millis(30), peer.read_u8())
                .await
                .is_err(),
            "premature ACK or duplicate SNACK"
        );
        assert_eq!(stat.load(Ordering::SeqCst), 11);
        peer.write_all(&data(0, 0x80)).await?;
        let ack = header(&mut peer).await?;
        assert_eq!(&ack[..2], &[0x10, 0x82]);
        assert_eq!(&ack[8..16], &LUN.to_be_bytes());
        assert_eq!(&ack[16..20], &[255; 4]);
        assert_eq!(&ack[20..24], &TTT.to_be_bytes());
        assert_eq!(&ack[28..32], &11u32.to_be_bytes());
        assert_eq!(&ack[40..44], &2u32.to_be_bytes());
        assert_eq!(&ack[44..48], &[0; 4]);
        Ok::<_, anyhow::Error>(())
    };
    let cancel = CancellationToken::new();
    let (out, ()) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(ctx.execute(&cancel), target)
    })
    .await
    .context("READ recovery stalled")??;
    assert_eq!(out.data, [vec![1; 512], vec![2; 512]].concat());
    assert_eq!(out.last_response.is_some(), separate);
    assert_eq!(ctx.link.cmd_sn.load(Ordering::SeqCst), 8);
    assert_eq!(stat.load(Ordering::SeqCst), 12);
    assert!(!ctx.link.conn.is_poisoned());
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn bad_digest_retransmits_only_damaged_data_and_defers_status() -> Result<()> {
    check_recovery(true, false).await
}

#[tokio::test]
async fn gap_delays_data_ack_and_separate_response() -> Result<()> {
    check_recovery(false, true).await
}

#[tokio::test]
async fn erl0_or_bad_header_never_triggers_snack() -> Result<()> {
    for (level, offset, expected) in [
        (0, HEADER_LEN + 4, "DataDigest"),
        (0, HEADER_LEN, "HeaderDigest"),
        (1, HEADER_LEN, "HeaderDigest"),
    ] {
        let (mut ctx, mut peer) = setup(level).await?;
        let target = async {
            header(&mut peer).await?;
            let mut bad = data(0, 0xc0);
            bad[offset] ^= 1;
            peer.write_all(&bad).await?;
            Ok::<_, anyhow::Error>(())
        };
        let cancel = CancellationToken::new();
        let (read, server) = timeout(Duration::from_secs(1), async {
            tokio::join!(ctx.execute(&cancel), target)
        })
        .await?;
        server?;
        let err = read.expect_err("bad digest accepted");
        assert!(format!("{err:#}").contains(expected));
        assert!(ctx.rt.acc.is_empty());
        // No SNACK was sent. The poisoned connection may already have closed
        // its socket, which the peer observes as EOF.
        assert!(!matches!(peer.try_read(&mut [0]), Ok(n) if n > 0));
        ctx.link.conn.kill_now();
    }
    Ok(())
}

#[tokio::test]
async fn repeated_crc_failure_bounds_retransmissions() -> Result<()> {
    let (mut ctx, mut peer) = setup(1).await?;
    let target = async {
        header(&mut peer).await?;
        let mut bad = data(0, 0xc0);
        bad[HEADER_LEN + 4] ^= 1;
        for _ in 0..3 {
            peer.write_all(&bad).await?;
            let snack = header(&mut peer).await?;
            assert_eq!(&snack[..2], &[0x10, 0x80]);
            assert_eq!(&snack[40..48], &1u64.to_be_bytes());
        }
        peer.write_all(&bad).await?;
        Ok::<_, anyhow::Error>(())
    };
    let cancel = CancellationToken::new();
    let (read, server) = timeout(Duration::from_secs(2), async {
        tokio::join!(ctx.execute(&cancel), target)
    })
    .await?;
    server?;
    assert!(
        read.expect_err("bad data accepted")
            .to_string()
            .contains("retransmissions")
    );
    assert!(ctx.rt.acc.is_empty());
    assert!(ctx.link.conn.is_poisoned());
    ctx.link.conn.graceful_quiesce(Duration::ZERO).await?;
    ctx.link.conn.kill_now();
    Ok(())
}

fn response(
    op: u8,
    itt: u32,
    sn: u32,
    fields: impl FnOnce(&mut [u8; HEADER_LEN]),
    data: &[u8],
) -> Vec<u8> {
    let mut h = [0; HEADER_LEN];
    h[..2].copy_from_slice(&[op, 0x80]);
    h[5..8].copy_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
    h[16..20].copy_from_slice(&itt.to_be_bytes());
    h[24..28].copy_from_slice(&sn.to_be_bytes());
    fields(&mut h);
    let mut out = h.to_vec();
    out.extend_from_slice(&crc32c(&h).to_le_bytes());
    if !data.is_empty() {
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(&crc32c(&out[HEADER_LEN + 4..]).to_le_bytes());
    }
    out
}

fn status(itt: u32, sn: u32) -> Vec<u8> {
    response(0x21, itt, sn, |_| {}, &[])
}

fn tur(
    ctx: &ReadCtx<'_>,
    itt: u32,
) -> iscsi_client_rs::state_machine::tur_states::TurCtx<'static> {
    iscsi_client_rs::state_machine::tur_states::TurCtx::new(
        ctx.link.clone(),
        &IttGen::new(itt.into()),
        Lun::new(LUN),
    )
}

#[tokio::test]
async fn status_gap_across_tasks_wraps_and_ignores_duplicates() -> Result<()> {
    let (ctx, mut peer) = setup(1).await?;
    ctx.link.exp_stat_sn.store(u32::MAX, Ordering::SeqCst);
    let mut a = tur(&ctx, 42);
    let mut b = tur(&ctx, 43);
    let cancel = CancellationToken::new();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let target = async {
        header(&mut peer).await?;
        header(&mut peer).await?;
        peer.write_all(&status(43, 0)).await?;
        let snack = header(&mut peer).await?;
        assert_eq!(&snack[..2], &[0x10, 0x81]);
        assert_eq!(&snack[16..24], &[255; 8]);
        assert_eq!(&snack[40..44], &[255; 4]);
        assert_eq!(&snack[44..48], &1u32.to_be_bytes());
        peer.write_all(&status(43, 0)).await?;
        rx.await?;
        peer.write_all(&status(42, u32::MAX)).await?;
        Ok::<_, anyhow::Error>(())
    };
    let second = async {
        b.execute(&cancel).await?;
        let _ = tx.send(());
        assert_eq!(ctx.link.exp_stat_sn.load(Ordering::SeqCst), u32::MAX);
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(target, a.execute(&cancel), second)
    })
    .await??;
    assert_eq!(ctx.link.exp_stat_sn.load(Ordering::SeqCst), 1);
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn corrupt_status_is_recovered_by_statsn() -> Result<()> {
    let (ctx, mut peer) = setup(1).await?;
    let mut task = tur(&ctx, 42);
    let cancel = CancellationToken::new();
    let target = async {
        header(&mut peer).await?;
        let mut bad = response(0x21, 42, 11, |_| {}, &[0; 4]);
        bad[52] ^= 1;
        peer.write_all(&bad).await?;
        let snack = header(&mut peer).await?;
        assert_eq!(&snack[..2], &[0x10, 0x81]);
        assert_eq!(&snack[40..44], &11u32.to_be_bytes());
        assert_eq!(&snack[44..48], &1u32.to_be_bytes());
        peer.write_all(&status(42, 11)).await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(task.execute(&cancel), target)
    })
    .await??;
    assert_eq!(ctx.link.exp_stat_sn.load(Ordering::SeqCst), 12);
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn later_tur_cannot_acknowledge_read_with_missing_data() -> Result<()> {
    let (mut ctx, mut peer) = setup(1).await?;
    let mut task = tur(&ctx, 43);
    let stat = ctx.link.exp_stat_sn.clone();
    let cancel = CancellationToken::new();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let target = async {
        header(&mut peer).await?;
        header(&mut peer).await?;
        peer.write_all(&data(1, 0x81)).await?;
        let snack = header(&mut peer).await?;
        assert_eq!(&snack[..2], &[0x10, 0x80]);
        peer.write_all(&status(43, 12)).await?;
        rx.await?;
        assert_eq!(stat.load(Ordering::SeqCst), 11);
        peer.write_all(&data(0, 0x80)).await?;
        Ok::<_, anyhow::Error>(())
    };
    let other = async {
        task.execute(&cancel).await?;
        let _ = tx.send(());
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(ctx.execute(&cancel), target, other)
    })
    .await??;
    assert_eq!(stat.load(Ordering::SeqCst), 13);
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn rejected_snack_routes_by_embedded_itt_and_consumes_status() -> Result<()> {
    let (mut ctx, mut peer) = setup(1).await?;
    let cancel = CancellationToken::new();
    let target = async {
        header(&mut peer).await?;
        peer.write_all(&data(1, 0x81)).await?;
        let snack = header(&mut peer).await?;
        peer.write_all(&response(0x3f, u32::MAX, 12, |h| h[2] = 3, &snack))
            .await?;
        Ok::<_, anyhow::Error>(())
    };
    let (read, server) = timeout(Duration::from_secs(2), async {
        tokio::join!(ctx.execute(&cancel), target)
    })
    .await?;
    server?;
    assert!(
        read.expect_err("rejected")
            .to_string()
            .contains("SNACK rejected")
    );
    assert_eq!(ctx.link.exp_stat_sn.load(Ordering::SeqCst), 13);
    assert!(!ctx.link.conn.is_poisoned());
    ctx.link.conn.kill_now();
    Ok(())
}

fn write_ctx(
    ctx: &ReadCtx<'_>,
) -> iscsi_client_rs::state_machine::write_states::WriteCtx<'static> {
    let mut cdb = [0; 16];
    iscsi_client_rs::control_block::write::build_write10(&mut cdb, 0, 2, 0, 0);
    iscsi_client_rs::state_machine::write_states::WriteCtx::new(
        ctx.link.clone(),
        Lun::new(LUN),
        &IttGen::new(42.into()),
        cdb,
        [vec![3; 512], vec![4; 512]].concat(),
    )
}

async fn read_payload(peer: &mut TcpStream, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0; len];
    peer.read_exact(&mut buf).await?;
    assert_eq!(peer.read_u32_le().await?, crc32c(&buf));
    Ok(buf)
}

#[tokio::test]
async fn write_recovers_r2t_gap_duplicate_and_overlapping_recovery_after_last_byte()
-> Result<()> {
    let (ctx, mut peer) =
        setup_with(1, |cfg| cfg.login.write_flow.max_outstanding_r2t = 2).await?;
    let mut write = write_ctx(&ctx);
    let cancel = CancellationToken::new();
    let r2t = |sn: u32, offset: u32, stat: u32| {
        response(
            0x31,
            42,
            stat,
            |h| {
                h[8..16].copy_from_slice(&LUN.to_be_bytes());
                h[20..24].copy_from_slice(&(TTT + sn).to_be_bytes());
                h[36..40].copy_from_slice(&sn.to_be_bytes());
                h[40..44].copy_from_slice(&offset.to_be_bytes());
                h[44..48].copy_from_slice(&512u32.to_be_bytes());
            },
            &[],
        )
    };
    let target = async {
        header(&mut peer).await?;
        peer.write_all(&r2t(1, 512, 11)).await?;
        peer.write_all(&r2t(1, 512, 11)).await?;
        let snack = header(&mut peer).await?;
        assert_eq!(&snack[..2], &[0x10, 0x80]);
        assert_eq!(&snack[40..48], &1u64.to_be_bytes());
        peer.write_all(&r2t(0, 0, 11)).await?;
        let mut last = [0; HEADER_LEN];
        for sn in 0..2 {
            last = header(&mut peer).await?;
            assert_eq!(last[0], 5);
            assert_eq!(&last[20..24], &(TTT + sn).to_be_bytes());
            assert_eq!(&last[24..28], &[0; 4]);
            assert_eq!(&last[28..32], &11u32.to_be_bytes());
            assert_eq!(read_payload(&mut peer, 512).await?, [3 + sn as u8; 512]);
        }
        peer.write_all(&response(0x3f, u32::MAX, 11, |h| h[2] = 2, &last))
            .await?;
        peer.write_all(&r2t(1, 512, 12)).await?;
        peer.write_all(&r2t(2, 512, 12)).await?;
        let retry = header(&mut peer).await?;
        assert_eq!(&retry[20..24], &(TTT + 2).to_be_bytes());
        assert_eq!(&retry[28..32], &12u32.to_be_bytes());
        assert_eq!(&retry[36..40], &[0; 4]);
        assert_eq!(read_payload(&mut peer, 512).await?, [4; 512]);
        peer.write_all(&status(42, 12)).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (result, ()) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(write.execute(&cancel), target)
    })
    .await??;
    assert_eq!(result.sent_bytes, 1024);
    assert_eq!(ctx.link.exp_stat_sn.load(Ordering::SeqCst), 13);
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn rejected_immediate_data_reuses_original_command_identity() -> Result<()> {
    use iscsi_client_rs::cfg::enums::YesNo;
    let (ctx, mut peer) = setup_with(1, |cfg| {
        cfg.login.write_flow.initial_r2t = YesNo::No;
        cfg.login.write_flow.immediate_data = YesNo::Yes;
    })
    .await?;
    let mut write = write_ctx(&ctx);
    let cancel = CancellationToken::new();
    let target = async {
        let first = header(&mut peer).await?;
        let payload = read_payload(&mut peer, 1024).await?;
        peer.write_all(&response(0x3f, u32::MAX, 11, |h| h[2] = 2, &first))
            .await?;
        let retry = header(&mut peer).await?;
        assert_eq!(&retry[..28], &first[..28]);
        assert_eq!(&retry[32..], &first[32..]);
        assert_eq!(read_payload(&mut peer, 1024).await?, payload);
        peer.write_all(&status(42, 12)).await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(write.execute(&cancel), target)
    })
    .await??;
    assert_eq!(ctx.link.cmd_sn.load(Ordering::SeqCst), 8);
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn resegmentation_preserves_acked_prefix_and_requires_matching_snack_tag()
-> Result<()> {
    check_resegmentation(false).await
}

#[tokio::test]
async fn segmented_read_retains_acknowledged_prefix() -> Result<()> {
    check_resegmentation(true).await
}

async fn check_resegmentation(segmented: bool) -> Result<()> {
    let (mut ctx, mut peer) =
        setup_with(1, |cfg| cfg.runtime.response_queue_capacity = 1).await?;
    ctx.read_len = 2048;
    let cancel = CancellationToken::new();
    let target = async {
        header(&mut peer).await?;
        peer.write_all(&data(0, 0xc0)).await?;
        let ack = header(&mut peer).await?;
        assert_eq!(ack[1], 0x82);
        peer.write_all(&data(2, 0x80)).await?;
        let run = header(&mut peer).await?;
        assert_eq!(run[1], 0x80);
        peer.write_all(&data(3, 0x81)).await?;
        let retry = header(&mut peer).await?;
        assert_eq!(&retry[..2], &[0x10, 0x83]);
        assert_eq!(&retry[40..48], &[0; 8]);
        let tag = u32::from_be_bytes(retry[20..24].try_into()?);
        assert!(tag != 0 && tag != u32::MAX);
        peer.write_all(&response(
            0x21,
            42,
            11,
            |h| h[36..40].copy_from_slice(&4u32.to_be_bytes()),
            &[],
        ))
        .await?;
        peer.write_all(&response(
            0x25,
            42,
            0,
            |h| {
                h[36..40].copy_from_slice(&1u32.to_be_bytes());
                h[40..44].copy_from_slice(&512u32.to_be_bytes());
            },
            &[8; 1536],
        ))
        .await?;
        peer.write_all(&response(
            0x21,
            42,
            11,
            |h| {
                h[20..24].copy_from_slice(&tag.to_be_bytes());
                h[36..40].copy_from_slice(&2u32.to_be_bytes());
            },
            &[],
        ))
        .await?;
        Ok::<_, anyhow::Error>(())
    };
    let conn = ctx.link.conn.clone();
    let ack = ctx.link.exp_stat_sn.clone();
    let read = async {
        if segmented {
            let result = ctx.segmented().execute(&cancel).await?;
            assert_eq!(result.data.len(), 2);
            assert_eq!(result.data[0].as_ref(), &[1; 512]);
            assert_eq!(result.data[1].as_ref(), &[8; 1536]);
        } else {
            let result = ctx.execute(&cancel).await?;
            assert_eq!(result.data, [vec![1; 512], vec![8; 1536]].concat());
        }
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(read, target)
    })
    .await??;
    assert_eq!(ack.load(Ordering::SeqCst), 12);
    conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn stalled_read_requests_only_data_after_last_ack() -> Result<()> {
    let (mut ctx, mut peer) = setup_with(1, |cfg| {
        cfg.runtime.timeout_connection = Duration::from_millis(900);
    })
    .await?;
    let target = async {
        header(&mut peer).await?;
        peer.write_all(&data(0, 0xc0)).await?;
        let ack = header(&mut peer).await?;
        assert_eq!(ack[1], 0x82);
        let retry = header(&mut peer).await?;
        assert_eq!(&retry[..2], &[0x10, 0x80]);
        assert_eq!(&retry[40..48], &[0, 0, 0, 1, 0, 0, 0, 0]);
        peer.write_all(&data(1, 0x81)).await?;
        Ok::<_, anyhow::Error>(())
    };
    let cancel = CancellationToken::new();
    let (result, ()) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(ctx.execute(&cancel), target)
    })
    .await??;
    assert_eq!(result.data, [vec![1; 512], vec![2; 512]].concat());
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn corrupt_async_notification_is_recovered_before_advancing_status() -> Result<()> {
    let (ctx, mut peer) = setup(1).await?;
    let mut command = tur(&ctx, 42);
    let cancel = CancellationToken::new();
    let target = async {
        header(&mut peer).await?;
        let event = response(0x32, u32::MAX, 11, |h| h[36] = 255, &[1, 2, 3]);
        let mut bad = event.clone();
        bad[HEADER_LEN + 4] ^= 1;
        peer.write_all(&bad).await?;
        let snack = header(&mut peer).await?;
        assert_eq!(&snack[..2], &[0x10, 0x81]);
        assert_eq!(&snack[40..48], &[0, 0, 0, 11, 0, 0, 0, 1]);
        peer.write_all(&event).await?;
        peer.write_all(&status(42, 12)).await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(command.execute(&cancel), target)
    })
    .await??;
    assert_eq!(ctx.link.exp_stat_sn.load(Ordering::SeqCst), 13);
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn data_out_pads_each_unaligned_segment_before_digest() -> Result<()> {
    let (ctx, mut peer) = setup_with(1, |cfg| {
        cfg.login.flow.max_recv_data_segment_length = 513;
    })
    .await?;
    let mut write = write_ctx(&ctx);
    let cancel = CancellationToken::new();
    let target = async {
        header(&mut peer).await?;
        peer.write_all(&response(
            0x31,
            42,
            11,
            |h| {
                h[8..16].copy_from_slice(&LUN.to_be_bytes());
                h[20..24].copy_from_slice(&TTT.to_be_bytes());
                h[44..48].copy_from_slice(&1024u32.to_be_bytes());
            },
            &[],
        ))
        .await?;
        for (sn, len) in [513usize, 511].into_iter().enumerate() {
            let h = header(&mut peer).await?;
            assert_eq!(h[1], if sn == 0 { 0 } else { 0x80 });
            assert_eq!(&h[5..8], &(len as u32).to_be_bytes()[1..]);
            assert_eq!(&h[36..40], &(sn as u32).to_be_bytes());
            assert_eq!(&h[40..44], &((sn * 513) as u32).to_be_bytes());
            let buf = read_payload(&mut peer, len.next_multiple_of(4)).await?;
            assert!(buf[len..].iter().all(|&b| b == 0));
            for (i, &byte) in buf[..len].iter().enumerate() {
                assert_eq!(byte, if sn * 513 + i < 512 { 3 } else { 4 });
            }
        }
        peer.write_all(&status(42, 11)).await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(write.execute(&cancel), target)
    })
    .await??;
    ctx.link.conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn crc_read_reuses_full_frame_with_separate_status() -> Result<()> {
    for level in [0, 1] {
        let (mut ctx, mut peer) = setup(level).await?;
        ctx.read_len = 4096;
        let mut previous = vec![0xa5; 4096 + 4];
        previous.truncate(4096);
        let ptr = previous.as_ptr();
        let mut ctx = ctx.with_buffer(previous);
        let cancel = CancellationToken::new();
        let target = async {
            header(&mut peer).await?;
            peer.write_all(&response(0x25, 42, 0, |_| {}, &[7; 4096]))
                .await?;
            peer.write_all(&response(
                0x21,
                42,
                11,
                |h| h[36..40].copy_from_slice(&1u32.to_be_bytes()),
                &[],
            ))
            .await?;
            Ok::<_, anyhow::Error>(())
        };
        let (read, ()) = timeout(Duration::from_secs(2), async {
            tokio::try_join!(ctx.execute(&cancel), target)
        })
        .await??;
        assert_eq!(read.data.as_ptr(), ptr);
        assert_eq!(read.data, vec![7; 4096]);
        assert!(read.last_response.is_some());
        ctx.link.conn.kill_now();
    }
    Ok(())
}

#[tokio::test]
async fn segmented_crc_read_strips_padding_and_digests() -> Result<()> {
    let (mut ctx, mut peer) = setup(0).await?;
    ctx.read_len = 8;
    let conn = ctx.link.conn.clone();
    let mut read = ctx.segmented();
    let cancel = CancellationToken::new();
    let target = async {
        header(&mut peer).await?;
        peer.write_all(&response(0x25, 42, 0, |_| {}, b"abc"))
            .await?;
        peer.write_all(&response(
            0x25,
            42,
            11,
            |h| {
                h[1] |= 1;
                h[36..40].copy_from_slice(&1u32.to_be_bytes());
                h[40..44].copy_from_slice(&3u32.to_be_bytes());
            },
            b"defgh",
        ))
        .await?;
        Ok::<_, anyhow::Error>(())
    };
    let (result, ()) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(read.execute(&cancel), target)
    })
    .await??;
    assert_eq!(result.data.len(), 2);
    assert_eq!(result.data[0].as_ref(), b"abc");
    assert_eq!(result.data[1].as_ref(), b"defgh");
    conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn reject_cannot_use_padding_or_digest_to_complete_a_truncated_bhs() -> Result<()> {
    let (mut ctx, mut peer) = setup(1).await?;
    let cancel = CancellationToken::new();
    let target = async {
        let original = header(&mut peer).await?;
        let reject = response(
            Opcode::Reject as u8,
            u32::MAX,
            11,
            |_| {},
            &original[..HEADER_LEN - 1],
        );
        peer.write_all(&reject).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (read, server) = timeout(Duration::from_secs(2), async {
        tokio::join!(ctx.execute(&cancel), target)
    })
    .await?;
    server?;
    let err = read.expect_err("accepted incomplete rejected header");
    assert!(format!("{err:#}").contains("truncated Reject"), "{err:#}");
    assert!(ctx.link.conn.is_poisoned());
    Ok(())
}

#[tokio::test]
async fn segmented_read_reuses_vector_and_exclusive_crc_frames() -> Result<()> {
    for level in [0, 1] {
        let (mut ctx, mut peer) = setup(level).await?;
        ctx.read_len = 8192;
        let conn = ctx.link.conn.clone();
        let mut previous = Vec::new();
        let cancel = CancellationToken::new();
        let mut retained = None;
        for round in 0..2u32 {
            let mut request = ReadCtx::new(
                ctx.link.clone(),
                ctx.lun,
                &IttGen::new((42 + round).into()),
                ctx.read_len,
                ctx.cdb,
            )
            .segmented()
            .with_buffer(std::mem::take(&mut previous));
            let target = async {
                header(&mut peer).await?;
                for sn in 0..2u32 {
                    peer.write_all(&response(
                        Opcode::ScsiDataIn as u8,
                        42 + round,
                        11 + round,
                        |h| {
                            if sn == 1 {
                                h[1] |= 1;
                            }
                            h[36..40].copy_from_slice(&sn.to_be_bytes());
                            h[40..44].copy_from_slice(&(sn * 4096).to_be_bytes());
                        },
                        &[1 + (round * 2 + sn) as u8; 4096],
                    ))
                    .await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let (read, ()) = timeout(Duration::from_secs(2), async {
                tokio::try_join!(request.execute(&cancel), target)
            })
            .await??;
            assert_eq!(read.data.len(), 2);
            for (index, part) in read.data.iter().enumerate() {
                assert_eq!(part.as_ref(), &[1 + (round * 2) as u8 + index as u8; 4096]);
            }
            if let Some((vector, frame, clone)) = retained.take() {
                assert_eq!(read.data.as_ptr(), vector);
                assert_eq!(read.data[0].as_ptr(), frame);
                assert_eq!(clone, bytes::Bytes::from_static(&[2; 4096]));
            } else {
                retained = Some((
                    read.data.as_ptr(),
                    read.data[0].as_ptr(),
                    read.data[1].clone(),
                ));
            }
            previous = read.data;
        }
        conn.kill_now();
    }
    Ok(())
}
