//! Run only against the disposable thin-provisioned TGT image.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use iscsi_client_rs::{
    client::pool::Pool,
    models::identifiers::Cid,
    scsi_cdb::{
        Read10, ReadCapacity10, Unmap, WriteSame10, WriteSame16,
        responses::read_capacity::parse_read_capacity10_zerocopy,
    },
    state_machine::{read_states::ReadCtx, tur_states::TurCtx, write_states::WriteCtx},
};
use serial_test::serial;

use super::common::{connect_cfg, get_lun, load_config, test_isid, test_path};

#[tokio::test]
#[serial]
async fn write_same_and_unmap_preserve_adjacent_blocks() -> Result<()> {
    if !test_path().starts_with("tests/configs/tgt/")
        || std::env::var("TEST_TGT_PROVISIONING").as_deref() != Ok("1")
    {
        eprintln!("skip: requires disposable TGT with thin provisioning");
        return Ok(());
    }

    let cfg = load_config()?;
    ensure!(cfg.login.transport.target_address.starts_with("127.0.0.1:"));
    ensure!(cfg.login.identity.target_name == "iqn.2025-08.example:disk0");
    let pool = Pool::new(&cfg);
    let cid = Cid::ZERO;
    let lun = get_lun();
    let tsih = pool
        .login_and_insert(
            Arc::from(cfg.login.identity.target_name.as_str()),
            test_isid(),
            cid,
            connect_cfg(&cfg).await?,
        )
        .await?;
    let _ = pool
        .execute_with_ctx(tsih, cid, |env| TurCtx::from_execute_env(env, lun))
        .await;
    pool.execute_with_ctx(tsih, cid, |env| TurCtx::from_execute_env(env, lun))
        .await?;
    let cap = pool
        .execute_with_ctx(tsih, cid, |env| {
            ReadCtx::from_execute_env(env, lun, 8, ReadCapacity10::new().build())
        })
        .await?;
    let cap = parse_read_capacity10_zerocopy(&cap.data)?;
    const START: u32 = 24000;
    let size = cap.block_len.get() as usize;
    ensure!(size == 4096 && cap.max_lba.get() >= START + 4);

    let read = || {
        pool.execute_with_ctx(tsih, cid, |env| {
            ReadCtx::from_execute_env(
                env,
                lun,
                (5 * size) as u32,
                Read10::new(START, 5).build(),
            )
        })
    };
    let mut expected = vec![0x5a; 5 * size];
    for (cdb, byte) in [
        (WriteSame10::new(START, 5)?.build(), 0x5a),
        (WriteSame16::new(u64::from(START) + 1, 3)?.build(), 0xa5),
    ] {
        let out = pool
            .execute_with_ctx(tsih, cid, |env| {
                WriteCtx::from_execute_env(env, lun, cdb, vec![byte; size])
            })
            .await?;
        assert_eq!(out.sent_bytes, size);
        expected[size..4 * size].fill(byte);
        ensure!(
            read().await?.data == expected,
            "WRITE SAME readback mismatch for opcode {:#x}",
            cdb[0]
        );
    }

    let lba = u64::from(START);
    let (cdb, params) = Unmap::new(&[(lba + 1, 1), (lba + 3, 1)])?.build();
    let out = pool
        .execute_with_ctx(tsih, cid, |env| {
            WriteCtx::from_execute_env(env, lun, cdb, params.clone())
        })
        .await?;
    assert_eq!(out.sent_bytes, params.len());
    // The test target backs deallocated blocks with sparse file holes.
    expected[size..2 * size].fill(0);
    expected[3 * size..4 * size].fill(0);
    ensure!(read().await?.data == expected, "UNMAP readback mismatch");
    pool.shutdown_gracefully(Duration::from_secs(5)).await
}
