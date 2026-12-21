// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{future::pending, io, sync::Arc, time::Duration};

use anyhow::Result;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

use crate::client::{
    cancellation::Cancellation,
    transport::{IoWatch, Side},
};

/// A connected socket whose peer never reads, plus a running watchdog.
async fn stalled_socket(
    io_timeout: Duration,
) -> Result<(TcpStream, TcpStream, Arc<IoWatch>, Arc<Cancellation>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let stream = TcpStream::connect(listener.local_addr()?).await?;
    let (peer, _) = listener.accept().await?;
    let stream = stream.into_std()?;
    let control = stream.try_clone()?;
    let stream = TcpStream::from_std(stream)?;
    let cancel = Arc::new(Cancellation::default());
    let watch = Arc::new(IoWatch::new(io_timeout, cancel.clone()));
    tokio::spawn(watch.clone().run(control));
    Ok((stream, peer, watch, cancel))
}

/// Write until the socket buffers fill up and the write blocks.
async fn fill(stream: &mut TcpStream) -> io::Result<()> {
    let chunk = vec![0; 1 << 20];
    loop {
        stream.write_all(&chunk).await?;
    }
}

fn is_timeout(error: &anyhow::Error) -> bool {
    crate::client::transport::is_timeout_error(error)
}

#[tokio::test]
async fn blocked_write_times_out_without_a_timer_per_write() -> Result<()> {
    let (mut stream, _peer, watch, cancel) =
        stalled_socket(Duration::from_millis(100)).await?;
    let error = timeout(
        Duration::from_secs(2),
        watch.guard("write PDU", Side::Write, fill(&mut stream)),
    )
    .await?
    .expect_err("blocked write must fail");
    assert!(is_timeout(&error), "{error:#}");
    assert!(cancel.is_cancelled());
    Ok(())
}

#[tokio::test]
async fn cancellation_wakes_blocked_write_immediately() -> Result<()> {
    let (mut stream, _peer, watch, cancel) =
        stalled_socket(Duration::from_secs(30)).await?;
    let canceller = cancel.clone();
    tokio::spawn(async move {
        sleep(Duration::from_millis(50)).await;
        canceller.cancel();
    });
    let error = timeout(
        Duration::from_secs(2),
        watch.guard("write PDU", Side::Write, fill(&mut stream)),
    )
    .await?
    .expect_err("cancelled write must fail");
    assert!(!is_timeout(&error), "{error:#}");
    Ok(())
}

#[tokio::test]
async fn dropped_operation_disarms_its_deadline() -> Result<()> {
    let (_stream, _peer, watch, cancel) =
        stalled_socket(Duration::from_millis(40)).await?;
    // Abandon an operation that would never finish.
    let abandoned = timeout(
        Duration::from_millis(5),
        watch.guard("read header", Side::Read, pending::<io::Result<()>>()),
    )
    .await;
    assert!(abandoned.is_err());
    sleep(Duration::from_millis(200)).await;
    assert!(
        !cancel.is_cancelled(),
        "stale deadline killed the connection"
    );
    Ok(())
}
