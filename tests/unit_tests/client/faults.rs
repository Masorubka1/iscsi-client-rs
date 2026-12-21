// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    cfg::config::Config,
    client::connection::ClientConnection,
    models::{
        common::HEADER_LEN,
        data_fromat::PduRequest,
        nop::{
            request::{NopOutRequest, NopOutRequestBuilder},
            response::NopInResponse,
        },
    },
};

async fn connected_pair(
    config: &str,
    read_timeout: Duration,
) -> Result<(Arc<ClientConnection>, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = Config::load_from_file(config)?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    cfg.runtime.timeout_connection = read_timeout;
    let conn = ClientConnection::connect(cfg, CancellationToken::new()).await?;
    let (peer, _) = listener.accept().await?;
    Ok((conn, peer))
}

async fn wait_until_poisoned(conn: &ClientConnection) -> Result<()> {
    timeout(Duration::from_secs(1), async {
        while !conn.is_poisoned() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .context("connection was not poisoned")?;
    Ok(())
}

const PLAIN: &str = "tests/configs/tgt/plain.yaml";

async fn assert_eof_poisons_connection(bytes: &[u8]) -> Result<()> {
    // The test deadline must expire before the connection's read timeout.
    let (conn, mut peer) = connected_pair(PLAIN, Duration::from_secs(5)).await?;
    peer.write_all(bytes).await?;
    peer.shutdown().await?;
    wait_until_poisoned(&conn).await
}

#[tokio::test]
async fn eof_before_bhs_poisons_connection() -> Result<()> {
    assert_eof_poisons_connection(&[]).await
}

#[tokio::test]
async fn truncated_bhs_poisons_connection() -> Result<()> {
    assert_eof_poisons_connection(&[0x20; 12]).await
}

#[tokio::test]
async fn truncated_payload_poisons_connection() -> Result<()> {
    let mut frame = [0; HEADER_LEN + 3];
    frame[0] = 0x20;
    frame[7] = 8;
    assert_eof_poisons_connection(&frame).await
}

#[tokio::test]
async fn read_timeout_poisons_connection() -> Result<()> {
    let (conn, _peer) = connected_pair(PLAIN, Duration::from_millis(50)).await?;
    wait_until_poisoned(&conn).await
}

async fn assert_invalid_digest(payload: &[u8], expected: &str) -> Result<()> {
    let (conn, mut peer) =
        connected_pair("tests/configs/tgt/crc.yaml", Duration::from_secs(2)).await?;
    let itt = 42.into();
    let header = NopOutRequestBuilder::new()
        .initiator_task_tag(itt)
        .target_task_tag(NopOutRequest::DEFAULT_TAG)
        .immediate();
    let mut header_buf = [0; HEADER_LEN];
    header.header.to_bhs_bytes(&mut header_buf)?;
    let request = PduRequest::<NopOutRequest>::new_request(header_buf, &conn.cfg);
    let mut pending = conn.send_request(itt, request).await?;

    let mut request = [0; HEADER_LEN + 4];
    peer.read_exact(&mut request).await?;
    let mut response = [0; HEADER_LEN];
    response[0] = 0x20;
    response[1] = 0x80;
    response[7] = payload.len() as u8;
    response[16..20].copy_from_slice(&request[16..20]);
    peer.write_all(&response).await?;
    // Corrupt the last digest. For a data PDU the header must pass validation
    // first.
    if !payload.is_empty() {
        peer.write_all(&crc32c::crc32c(&response).to_le_bytes())
            .await?;
        peer.write_all(payload).await?;
    }
    peer.write_all(&0xdead_beefu32.to_le_bytes()).await?;
    let error = conn
        .read_response::<NopInResponse>(&mut pending)
        .await
        .expect_err("invalid digest must fail");
    assert!(error.to_string().contains(expected), "{error:#}");
    assert!(conn.is_poisoned());
    Ok(())
}

#[tokio::test]
async fn invalid_header_digest_poisons_connection() -> Result<()> {
    assert_invalid_digest(&[], "HeaderDigest mismatch").await
}

#[tokio::test]
async fn invalid_data_digest_poisons_connection() -> Result<()> {
    assert_invalid_digest(b"ping", "DataDigest mismatch").await
}

#[tokio::test]
async fn parent_cancellation_wakes_idle_reader_and_pending_request() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = Config::load_from_file(PLAIN)?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    cfg.runtime.timeout_connection = Duration::from_secs(30);
    let parent = CancellationToken::new();
    let conn = ClientConnection::connect(cfg, parent.clone()).await?;
    let (_peer, _) = listener.accept().await?;
    let mut pending = conn.pending.register(Default::default())?;
    tokio::task::yield_now().await;
    parent.cancel();
    assert!(
        timeout(Duration::from_secs(1), pending.recv())
            .await?
            .is_err()
    );
    wait_until_poisoned(&conn).await?;
    assert!(conn.ensure_writable().is_err());
    Ok(())
}
