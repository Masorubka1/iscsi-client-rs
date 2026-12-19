// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Closed-loop READ(10)/WRITE(10) on disposable CI LUNs.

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
use rand::{RngExt, SeedableRng, rngs::StdRng};
use tokio::task::JoinSet;

const REGION: usize = 64 * 1024 * 1024;

struct Disk {
    lun: Lun,
    block: usize,
    pattern: Vec<u8>,
}

async fn batch(
    session: &Arc<Session>,
    disk: &Arc<Disk>,
    bytes: usize,
    depth: usize,
    count: usize,
    write: bool,
) -> Result<Vec<Duration>> {
    let mut tasks = JoinSet::new();
    for lane in 0..depth {
        let session = session.clone();
        let disk = disk.clone();
        tasks.spawn(async move {
            let blocks = u16::try_from(bytes / disk.block)?;
            let mut latencies = Vec::with_capacity(count / depth);
            for index in (lane..count).step_by(depth) {
                let lba = u32::try_from(index * bytes / disk.block)?;
                let pattern = &disk.pattern[index * bytes..(index + 1) * bytes];
                let started = Instant::now();
                if write {
                    let cdb = Write10::new(lba, blocks).build();
                    session
                        .execute_with_ctx(Cid::ZERO, |env| {
                            WriteCtx::from_execute_env(
                                env,
                                disk.lun,
                                cdb,
                                pattern.to_vec(),
                            )
                        })
                        .await?;
                    latencies.push(started.elapsed());
                } else {
                    let cdb = Read10::new(lba, blocks).build();
                    let read = session
                        .execute_with_ctx(Cid::ZERO, |env| {
                            ReadCtx::from_execute_env(env, disk.lun, bytes as u32, cdb)
                        })
                        .await?;
                    latencies.push(started.elapsed());
                    ensure!(read.data[..] == *pattern, "read mismatch at LBA {lba}");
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
    let profile =
        std::env::var("ISCSI_BENCH_PROFILE").unwrap_or_else(|_| "tgt-plain".into());
    let path = match profile.as_str() {
        "tgt-plain" => "tgt/plain",
        "lio-plain" => "lio/plain",
        "lio-crc" => "lio/crc",
        "lio-erl1" => "lio/erl1",
        "truenas-plain" => "truenas/plain",
        _ => anyhow::bail!("unknown benchmark profile {profile}"),
    };
    let lun = Lun::new(if profile == "truenas-plain" {
        0
    } else {
        1 << 48
    });
    let mut cfg = Config::load_from_file(format!("tests/configs/{path}.yaml"))?;
    let address = format!("127.0.0.1:{}", port.parse::<u16>()?);
    if profile == "tgt-plain" {
        cfg.login.transport.target_address = address;
        cfg.login.identity.target_name = "iqn.2025-08.example:benchmark".into();
    } else {
        ensure!(
            cfg.login.transport.target_address == address,
            "unexpected CI target address"
        );
    }
    cfg.runtime.max_sessions = 1;
    cfg.runtime.max_connection_recovery_attempts = 0;
    let pool = Pool::new(&cfg);
    let id = pool.login_sessions_from_cfg(&cfg).await?[0];
    let session = pool.session(id)?;
    let _ = session
        .execute_with_ctx(Cid::ZERO, |env| TurCtx::from_execute_env(env, lun))
        .await;
    let capacity = session
        .execute_with_ctx(Cid::ZERO, |env| {
            ReadCtx::from_execute_env(env, lun, 8, ReadCapacity10::new().build())
        })
        .await?;
    ensure!(capacity.data.len() == 8, "invalid READ CAPACITY response");
    let last = u32::from_be_bytes(capacity.data[..4].try_into()?);
    let block = u32::from_be_bytes(capacity.data[4..].try_into()?) as usize;
    ensure!(
        matches!(block, 512 | 4096)
            && (u64::from(last) + 1) * block as u64 >= REGION as u64,
        "expected disposable 512 B or 4 KiB LUN >=64 MiB"
    );
    // Avoid measuring compression of repeating bytes on ZFS.
    let mut pattern = vec![0; REGION];
    StdRng::seed_from_u64(42).fill(&mut pattern[..]);
    let disk = Arc::new(Disk {
        lun,
        block,
        pattern,
    });
    let mut csv = String::from(
        "profile,block_bytes,operation,bytes,queue_depth,operations,iops,mib_s,p50_us,\
         p99_us\n",
    );
    for bytes in [4096, 65536, 262144] {
        for depth in [1, 8, 32] {
            let count = (REGION / bytes).min(2048);
            for write in [true, false] {
                batch(&session, &disk, bytes, depth, 64, write).await?;
                let start = Instant::now();
                let mut samples =
                    batch(&session, &disk, bytes, depth, count, write).await?;
                let iops = count as f64 / start.elapsed().as_secs_f64();
                ensure!(samples.len() == count, "missing samples");
                samples.sort_unstable();
                let percentile =
                    |p: usize| samples[(count * p).div_ceil(100) - 1].as_secs_f64() * 1e6;
                let op = if write { "write" } else { "read" };
                let row = format!(
                    "{profile},{block},{op},{bytes},{depth},{count},{iops:.2},{:.2},{:.\
                     2},{:.2}\n",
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
    std::fs::create_dir_all("target")?;
    std::fs::write("target/iscsi-bench.csv", csv).context("save benchmark results")
}
