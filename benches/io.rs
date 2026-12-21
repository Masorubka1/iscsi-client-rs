// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Closed-loop READ(10)/WRITE(10) on disposable CI LUNs.

#[path = "support/metrics.rs"]
mod metrics;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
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

#[derive(Clone, Copy)]
enum Operation {
    Write,
    Read,
    ReadVerified,
    ReadSegmented,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
            Self::ReadVerified => "read_verified",
            Self::ReadSegmented => "read_segmented",
        }
    }
}

#[derive(Clone, Copy)]
enum Limit {
    Count(usize),
    Until(Instant),
}

async fn batch(
    session: &Arc<Session>,
    disk: &Arc<Disk>,
    bytes: usize,
    depth: usize,
    limit: Limit,
    op: Operation,
) -> Result<Vec<Duration>> {
    let mut tasks = JoinSet::new();
    for lane in 0..depth {
        let session = session.clone();
        let disk = disk.clone();
        tasks.spawn(async move {
            let blocks = u16::try_from(bytes / disk.block)?;
            let mut latencies = Vec::new();
            let slots = REGION / bytes;
            let mut index = lane;
            let mut previous = Vec::new();
            let mut segments = Vec::new();
            while match limit {
                Limit::Until(end) => Instant::now() < end,
                Limit::Count(count) => index < count,
            } {
                let slot = index % slots;
                index += depth;
                let lba = u32::try_from(slot * bytes / disk.block)?;
                let pattern = &disk.pattern[slot * bytes..(slot + 1) * bytes];
                let started = Instant::now();
                if matches!(op, Operation::Write) {
                    let cdb = Write10::new(lba, blocks).build();
                    session
                        .execute_with_ctx(Cid::ZERO, |env| {
                            WriteCtx::from_slice(env, disk.lun, cdb, pattern)
                        })
                        .await?;
                    latencies.push(started.elapsed());
                } else if matches!(op, Operation::ReadSegmented) {
                    let cdb = Read10::new(lba, blocks).build();
                    let read = session
                        .execute_with_ctx(Cid::ZERO, |env| {
                            ReadCtx::from_execute_env(env, disk.lun, bytes as u32, cdb)
                                .segmented()
                                .with_buffer(std::mem::take(&mut segments))
                        })
                        .await?;
                    latencies.push(started.elapsed());
                    let received: usize = read.data.iter().map(|part| part.len()).sum();
                    ensure!(received == bytes, "short segmented read at LBA {lba}");
                    segments = read.data;
                } else {
                    let cdb = Read10::new(lba, blocks).build();
                    let read = session
                        .execute_with_ctx(Cid::ZERO, |env| {
                            ReadCtx::from_execute_env(env, disk.lun, bytes as u32, cdb)
                                .with_buffer(std::mem::take(&mut previous))
                        })
                        .await?;
                    latencies.push(started.elapsed());
                    ensure!(read.data.len() == bytes, "short read at LBA {lba}");
                    if matches!(op, Operation::ReadVerified) {
                        ensure!(read.data[..] == *pattern, "read mismatch at LBA {lba}");
                    }
                    previous = read.data;
                }
            }
            Ok::<_, anyhow::Error>(latencies)
        });
    }
    let mut samples = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        samples.extend(joined??);
    }
    Ok(samples)
}

#[tokio::main]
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
    let full = std::env::var("ISCSI_BENCH_FULL").as_deref() == Ok("1");
    let sizes: &[usize] = match std::env::var("ISCSI_BENCH_BYTES").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("all") => &[4096, 65536, 262144],
        Ok("4096") if full => &[4096],
        Ok("65536") if full => &[65536],
        Ok("262144") if full => &[262144],
        _ => anyhow::bail!("invalid ISCSI_BENCH_BYTES"),
    };
    if full && profile != "tgt-plain" {
        ensure!(
            std::env::var("ISCSI_BENCH_TAP").as_deref() == Ok("1"),
            "full VM runs require TAP"
        );
        cfg.login.transport.target_address = "192.0.2.2:3260".into();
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
    std::fs::create_dir_all("target")?;
    use std::io::Write;
    let mut csv = std::fs::File::create("target/iscsi-bench.partial")?;
    writeln!(
        csv,
        "profile,block_bytes,operation,bytes,queue_depth,operations,iops,mib_s,p50_us,\
         p99_us,cpu_pct,allocs_per_op,mode,trial,seconds,trial_seconds"
    )?;
    let trial_seconds = if full { 180 } else { 0 };
    let mode = if full { "full" } else { "smoke" };
    if full {
        // Timed writes may stop before covering every block.
        batch(
            &session,
            &disk,
            262144,
            8,
            Limit::Count(REGION / 262144),
            Operation::Write,
        )
        .await?;
    }
    for &bytes in sizes {
        for depth in [1, 8, 32] {
            for op in [
                Operation::Write,
                Operation::ReadVerified,
                Operation::Read,
                Operation::ReadSegmented,
            ] {
                let warmup = if full {
                    Limit::Until(Instant::now() + Duration::from_secs(5))
                } else {
                    Limit::Count(64)
                };
                batch(&session, &disk, bytes, depth, warmup, op).await?;
                for trial in 1..=if full { 3 } else { 1 } {
                    let before = metrics::calls();
                    let cpu = metrics::cpu_seconds();
                    let start = Instant::now();
                    let limit = if full {
                        Limit::Until(start + Duration::from_secs(trial_seconds))
                    } else {
                        Limit::Count((REGION / bytes).min(2048))
                    };
                    let mut samples =
                        batch(&session, &disk, bytes, depth, limit, op).await?;
                    let seconds = start.elapsed().as_secs_f64();
                    let cpu_pct = (metrics::cpu_seconds() - cpu) * 100. / seconds;
                    let count = samples.len();
                    ensure!(count > 0, "missing samples");
                    let allocs = (metrics::calls() - before) as f64 / count as f64;
                    let iops = count as f64 / seconds;
                    samples.sort_unstable();
                    let percentile = |p: usize| {
                        samples[(count * p).div_ceil(100) - 1].as_secs_f64() * 1e6
                    };
                    let op = op.name();
                    let mib = iops * bytes as f64 / 1048576.;
                    let (p50, p99) = (percentile(50), percentile(99));
                    let row = format!(
                        "{profile},{block},{op},{bytes},{depth},{count},{iops:.2},{mib:.\
                         2},{p50:.2},{p99:.2},{cpu_pct:.2},{allocs:.3},{mode},{trial},\
                         {seconds:.4},{trial_seconds}"
                    );
                    println!(
                        "{profile} {op} {bytes} bytes QD {depth} trial {trial}: \
                         {iops:.1} IOPS, {mib:.2} MiB/s, p50 {p50:.1} us, p99 {p99:.1} \
                         us, CPU {cpu_pct:.1}%, {allocs:.3} allocs/op"
                    );
                    writeln!(csv, "{row}")?;
                }
            }
        }
    }
    drop(csv);
    std::fs::rename("target/iscsi-bench.partial", "target/iscsi-bench.csv")?;
    pool.shutdown_gracefully(Duration::from_secs(5)).await?;
    Ok(())
}
