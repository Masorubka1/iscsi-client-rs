// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Read-only fault injection against a live ERL1 target with both digests.

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use iscsi_client_rs::{
    cfg::enums::Digest,
    client::pool_sessions::Pool,
    models::{common::HEADER_LEN, identifiers::Cid},
    scsi_cdb::Read10,
    state_machine::{read_states::ReadCtx, tur_states::TurCtx},
};
use serial_test::serial;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

use super::common::{connect_cfg, get_lun, load_config, test_isid};

async fn corrupt_one_segment(
    listener: TcpListener,
    address: String,
    mut armed: oneshot::Receiver<()>,
    recovered: oneshot::Sender<()>,
) -> Result<()> {
    let (mut client, _) = listener.accept().await?;
    client.set_nodelay(true)?;
    let mut target = TcpStream::connect(address).await?;
    target.set_nodelay(true)?;
    let (mut downstream, mut upstream) = client.split();
    let (mut reader, mut writer) = target.split();
    let forward = tokio::io::copy(&mut downstream, &mut writer);
    let inject = async {
        let mut damaged = None;
        let mut recovered = Some(recovered);
        loop {
            let mut h = [0; HEADER_LEN];
            reader.read_exact(&mut h).await?;
            let len = u32::from_be_bytes([0, h[5], h[6], h[7]]) as usize;
            let digest = if h[0] == 0x23 { 0 } else { 4 };
            let start = usize::from(h[4]) * 4 + digest;
            let mut body =
                vec![0; start + len.next_multiple_of(4) + digest * usize::from(len > 0)];
            reader.read_exact(&mut body).await?;
            if h[0] == 0x25 && len > 0 {
                let key = (
                    u32::from_be_bytes(h[16..20].try_into()?),
                    u32::from_be_bytes(h[36..40].try_into()?),
                );
                if damaged.as_ref() == Some(&key) {
                    if let Some(notify) = recovered.take() {
                        let _ = notify.send(());
                    }
                } else if damaged.is_none() && armed.try_recv().is_ok() {
                    ensure!(h[1] & 1 == 0, "expected a multi-sequence READ");
                    damaged = Some(key);
                    body[start] ^= 1;
                }
            }
            upstream.write_all(&h).await?;
            upstream.write_all(&body).await?;
        }
    };
    tokio::select! {
        result = forward => {result?; Ok(())},
        result = inject => result,
    }
}

#[tokio::test]
#[serial]
async fn read_retransmits_corrupt_data_from_target() -> Result<()> {
    let mut cfg = load_config()?;
    if cfg.login.recovery.error_recovery_level != 1 {
        eprintln!("skip: requires an ERL1 target");
        return Ok(());
    }
    ensure!(
        cfg.login.integrity.header_digest == Digest::CRC32C
            && cfg.login.integrity.data_digest == Digest::CRC32C,
        "test requires both CRC32C digests"
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = std::mem::replace(
        &mut cfg.login.transport.target_address,
        listener.local_addr()?.to_string(),
    );
    let (arm, armed) = oneshot::channel();
    let (notify, recovered) = oneshot::channel();
    let proxy = corrupt_one_segment(listener, address, armed, notify);
    let client = async {
        let pool = Pool::new(&cfg);
        let conn = connect_cfg(&cfg).await?;
        let tsih = pool
            .login_and_insert(
                Arc::from(cfg.login.identity.target_name.as_str()),
                test_isid(),
                Cid::ZERO,
                conn.clone(),
            )
            .await?;
        let lun = get_lun();
        let _ = pool
            .execute_with_ctx(tsih, Cid::ZERO, |env| TurCtx::from_execute_env(env, lun))
            .await;
        let capacity = pool
            .execute_with_ctx(tsih, Cid::ZERO, |env| {
                ReadCtx::from_execute_env(
                    env,
                    lun,
                    8,
                    iscsi_client_rs::scsi_cdb::ReadCapacity10::new().build(),
                )
            })
            .await?;
        let block = u32::from_be_bytes(capacity.data[4..8].try_into()?);
        ensure!(block > 0, "invalid block size");
        let blocks = u16::try_from(cfg.login.flow.max_burst_length / block + 1)?;
        let bytes = u32::from(blocks)
            .checked_mul(block)
            .context("transfer length overflow")?;
        let read = || {
            pool.execute_with_ctx(tsih, Cid::ZERO, |env| {
                ReadCtx::from_execute_env(env, lun, bytes, Read10::new(0, blocks).build())
            })
        };
        let reference = read().await.context("reference READ")?;
        arm.send(()).expect("proxy still running");
        let retried = read().await.context("READ after DataDigest fault")?;
        recovered.await?;
        assert_eq!(retried.data, reference.data);
        assert!(!conn.is_poisoned());
        conn.kill_now();
        Ok::<(), anyhow::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(45), async {
        tokio::select! {
            biased;
            result = client => result,
            result = proxy => {result?; anyhow::bail!("proxy disconnected")},
        }
    })
    .await?
}
