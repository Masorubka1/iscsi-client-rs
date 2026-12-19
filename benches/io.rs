// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Closed-loop READ(10)/WRITE(10) on a disposable 4 KiB TGT LUN.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use iscsi_client_rs::{
    cfg::config::Config,
    client::pool_sessions::{Pool, Session},
    models::identifiers::{Cid, Lun},
    scsi_cdb::{Read10, ReadCapacity10, Write10},
    state_machine::{read_states::ReadCtx, tur_states::TurCtx, write_states::WriteCtx},
};
use tokio::task::JoinSet;

const LUN: Lun = Lun::new(1 << 48);
const BLOCK: usize = 4096;

async fn batch(
    session: &Arc<Session>,
    bytes: usize,
    depth: usize,
    count: usize,
    write: bool,
) -> Result<Vec<Duration>> {
    let mut tasks = JoinSet::new();
    for lane in 0..depth {
        let session = session.clone();
        tasks.spawn(async move {
            let blocks = u16::try_from(bytes / BLOCK)?;
            let mut latencies = Vec::with_capacity(count / depth);
            for index in (lane..count).step_by(depth) {
                let lba = u32::try_from(index * bytes / BLOCK)?;
                let pattern = (index as u8).wrapping_add(1);
                let started = Instant::now();
                if write {
                    let cdb = Write10::new(lba, blocks).build();
                    session
                        .execute_with_ctx(Cid::ZERO, |env| {
                            WriteCtx::from_execute_env(
                                env,
                                LUN,
                                cdb,
                                vec![pattern; bytes],
                            )
                        })
                        .await?;
                    latencies.push(started.elapsed());
                } else {
                    let cdb = Read10::new(lba, blocks).build();
                    let read = session
                        .execute_with_ctx(Cid::ZERO, |env| {
                            ReadCtx::from_execute_env(env, LUN, bytes as u32, cdb)
                        })
                        .await?;
                    latencies.push(started.elapsed());
                    ensure!(
                        read.data.len() == bytes
                            && read.data.iter().all(|&b| b == pattern),
                        "read mismatch at LBA {lba}"
                    );
                }
            }
            Ok::<_, anyhow::Error>(latencies)
        });
    }
    let mut samples = Vec::with_capacity(count);
    while let Some(joined) = tasks.join_next().await {
        samples.extend(joined??);
    }
    Ok(samples)
}

#[tokio::main(worker_threads = 4)]
async fn main() -> Result<()> {
    let Ok(port) = std::env::var("ISCSI_BENCH_DISPOSABLE_PORT") else {
        eprintln!("Run bash ci/bench.sh to create a disposable target");
        return Ok(());
    };
    let mut cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    cfg.login.transport.target_address = format!("127.0.0.1:{}", port.parse::<u16>()?);
    cfg.login.identity.target_name = "iqn.2025-08.example:benchmark".into();
    cfg.runtime.max_connection_recovery_attempts = 0;
    let pool = Pool::new(&cfg);
    let id = pool.login_sessions_from_cfg(&cfg).await?[0];
    let session = pool.session(id)?;
    let _ = session
        .execute_with_ctx(Cid::ZERO, |env| TurCtx::from_execute_env(env, LUN))
        .await;
    let capacity = session
        .execute_with_ctx(Cid::ZERO, |env| {
            ReadCtx::from_execute_env(env, LUN, 8, ReadCapacity10::new().build())
        })
        .await?;
    ensure!(
        capacity.data.len() == 8
            && capacity.data[4..] == (BLOCK as u32).to_be_bytes()
            && u32::from_be_bytes(capacity.data[..4].try_into()?) >= 16383,
        "expected disposable 4 KiB LUN >=64 MiB"
    );
    let mut csv =
        String::from("operation,bytes,queue_depth,operations,iops,mib_s,p50_us,p99_us\n");
    for bytes in [BLOCK, 65536, 262144] {
        for depth in [1, 8, 32] {
            let count = (64 * 1024 * 1024 / bytes).min(2048);
            for write in [true, false] {
                batch(&session, bytes, depth, 64, write).await?;
                let start = Instant::now();
                let mut samples = batch(&session, bytes, depth, count, write).await?;
                let iops = count as f64 / start.elapsed().as_secs_f64();
                ensure!(samples.len() == count, "missing samples");
                samples.sort_unstable();
                let percentile =
                    |p: usize| samples[(count * p).div_ceil(100) - 1].as_secs_f64() * 1e6;
                let op = if write { "write" } else { "read" };
                let row = format!(
                    "{op},{bytes},{depth},{count},{iops:.2},{:.2},{:.2},{:.2}\n",
                    iops * bytes as f64 / 1048576.,
                    percentile(50),
                    percentile(99)
                );
                print!("{row}");
                csv.push_str(&row);
            }
        }
    }
    pool.shutdown_gracefully(Duration::from_secs(5)).await?;
    std::fs::write("target/iscsi-bench.csv", csv).context("save benchmark results")
}
