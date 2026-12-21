[![crates.io](https://img.shields.io/crates/v/iscsi-client-rs.svg)](https://crates.io/crates/iscsi-client-rs)
[![docs.rs](https://docs.rs/iscsi-client-rs/badge.svg)](https://docs.rs/iscsi-client-rs)
[![license](https://img.shields.io/crates/l/iscsi-client-rs.svg)](./LICENSE-AGPL-3.0.md)

# iscsi-client-rs

Pure-Rust iSCSI initiator library for TCP targets. It builds/parses PDUs, performs login, and runs SCSI commands asynchronously.

> Status: tested in CI against `tgt`, `LIO/targetcli`, and `TrueNAS SCALE`.

## What is here

* Plain login, CHAP and Mutual CHAP
* Pool-based session/connection management
* State machines for login, NOP, READ, WRITE, TUR, MODE SENSE, REPORT LUNS, REQUEST SENSE, INQUIRY, logout
* CRC32C header/data digests
* Multi-connection sessions and connection recovery
* No C dependencies

The client emits tracing events without installing a subscriber. Enable
`features = ["logger"]` to use `cfg::logger::init_logger`. This optional
subscriber pulls in `sharded-slab`.

## Important

All SCSI I/O must go through `Pool::execute_with_ctx(...)`. The raw
`ClientConnection` send/receive methods are internal because the pool owns:

* `ITT`, `CmdSN`, `ExpStatSN`
* per-ITT response channels
* unsolicited `NOP-In` auto-replies
* graceful shutdown and poisoned-connection recovery

`runtime.ResponseQueueCapacity` controls the buffered response PDUs per
in-flight command. `runtime.MaxConnectionRecoveryAttempts` controls retries
after a poisoned connection fails; `0` disables retries. Both are required.

## Quick Start

```rust
use anyhow::Result;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use iscsi_client_rs::{
    cfg::config::Config,
    client::{client::ClientConnection, pool_sessions::Pool},
    models::identifiers::{Cid, Isid},
};

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = Config::load_from_file("./config.yaml")?;
    let cancel = CancellationToken::new();
    let pool = Pool::with_cancel(&cfg, cancel.clone());

    let (isid, _) = Isid::generate();
    let cid = Cid::ZERO;
    let conn = ClientConnection::connect(cfg.clone(), pool.cancel_token().child_token()).await?;
    let target_name: Arc<str> = Arc::from(cfg.login.identity.target_name.clone());
    let tsih = pool.login_and_insert(target_name, isid, cid, conn).await?;

    let _ = (tsih, cid);
    Ok(())
}
```

## Usage

```rust
use iscsi_client_rs::{
    models::nop::request::NopOutRequest,
    state_machine::nop_states::NopCtx,
};

let lun = 1u64 << 48;
pool.execute_with_ctx(tsih, cid, move |env| {
    NopCtx::from_execute_env(env, lun, NopOutRequest::DEFAULT_TAG)
})
.await?;
```

```rust
use iscsi_client_rs::{
    models::identifiers::Lun,
    scsi_cdb::Read10,
    state_machine::read_states::ReadCtx,
};

let lun = Lun::new(1u64 << 48);
let blocks = 64u16;
let block_size = 4096u32;
let read_len = u32::from(blocks) * block_size;

let cdb = Read10::new(0, blocks).build();

let out = pool.execute_with_ctx(tsih, cid, move |env| {
    ReadCtx::from_execute_env(env, lun, read_len, cdb)
})
.await?;

let _data = out.data;
```

For repeated READs, keep a `Vec<u8>` per worker and chain
`.with_buffer(std::mem::take(&mut previous))` on the next `ReadCtx` inside
the builder. After consuming the result, set `previous = out.data`.
The connection can reuse up to 32 matching frames (4–256 KiB plus digests).
Concurrent requests may exchange buffers. Larger multi-segment reads can
reuse the vector to assemble the result. The benchmark uses this option.

For a READ that spans multiple Data-In PDUs, use `.segmented()` to avoid
copying them into one contiguous vector. The result owns ordered
`bytes::Bytes` views of verified payloads, excluding padding and digests.
Each view keeps its receive allocation alive. The default READ still
returns a contiguous `Vec<u8>`. Passing the previous segmented result to
`.with_buffer()` reuses the vector and offers exclusively owned frames to
the same bounded connection pool. Cloned segments remain valid and are
skipped without copying.

```rust
// Keep one vector per worker across requests.
let mut previous = Vec::new();
for cdb in commands {
    let out = session.execute_with_ctx(Cid::ZERO, |env| {
        ReadCtx::from_execute_env(env, lun, read_len, cdb)
            .segmented()
            .with_buffer(std::mem::take(&mut previous))
    }).await?;
    for segment in &out.data {
        consume(segment);
    }
    previous = out.data;
}
```

```rust
use iscsi_client_rs::{
    models::identifiers::Lun,
    scsi_cdb::Write10,
    state_machine::write_states::WriteCtx,
};

let lun = Lun::new(1u64 << 48);
let blocks = 64u16;
let block_size = 4096u32;
let payload = vec![0u8; (u32::from(blocks) * block_size) as usize];

let cdb = Write10::new(0, blocks).build();

pool.execute_with_ctx(tsih, cid, |env| {
    WriteCtx::from_slice(env, lun, cdb, &payload)
})
.await?;
```

## Cancelling a SCSI task

Keep the original READ, WRITE or TUR future running. Once its command has
been sent, use the context's ITT on the same connection:

```rust
let result = pool.session(tsih)?.abort_task(cid, itt).await?;
```

Check the returned `TaskManagementResponseCode`. A refusal leaves the original
task pending. After `FunctionComplete`, an outstanding waiter returns
`client::TaskAborted` unless a final response was already queued. Dropping
the original future only releases its local registration. It does not send
ABORT TASK.

## Logical unit reset

```rust
let result = pool.session(tsih)?.logical_unit_reset(cid, lun).await?;
```

**A reset can interrupt I/O from every initiator using the LU.** The client
pauses new SCSI command submissions in the issuing session while the reset is
pending. Keep polling existing commands so writes can service R2Ts. On
`FunctionComplete`, pending commands for the selected LUN across all CIDs
in that session return `client::TaskAborted` unless a final reply was already
queued. A target refusal leaves the commands pending. The client never retries
the reset automatically.

## Mutual CHAP

Set `login.auth` as shown below. Replace both example secrets with distinct
credentials configured on the target. The target must return its configured
name and a valid response to a fresh challenge before operational negotiation.

```yaml
login:
  auth:
    AuthMethod: MutualCHAP
    initiator:
      username: initiator-user
      secret: replace-initiator-secret
    target:
      username: target-user
      secret: replace-target-secret
```

See [the LIO test configuration](tests/configs/lio/mutual.yaml) for a full
example. Existing one-way CHAP configurations continue to use `AuthMethod: CHAP`
with `username` and `secret` directly under `auth`.

## Error recovery

Set `login.recovery.ErrorRecoveryLevel` to `1` for ordered normal sessions.
The leading login must explicitly confirm level 1. Additional connections
inherit the session level and track their own StatSN. Discovery uses level 0.
See the [LIO configuration with CRC32C](tests/configs/lio/erl1.yaml).

* READ requests missing or corrupt Data-In PDUs by DataSN. DataACK waits for
  contiguous data. If buffering exceeds `ResponseQueueCapacity`, R-Data
  recovery keeps the last acknowledged prefix and checks the new SNACK tag.
* WRITE requests missing R2Ts by R2TSN. A recovery R2T can request bytes
  already sent. A digest rejection of immediate data retries the same command
  with its original ITT and CmdSN.
* Status SNACK requests missing or damaged numbered responses. ExpStatSN
  advances only across completed responses. A stalled pool exchange sends
  a NOP-Out probe after half of `TimeoutConnection` to expose a lost status.

Both ordering keys must be `Yes`. Digest recovery requires CRC32C. Repeated
digest failures are limited to three retries. Invalid header digests,
unrecoverable sequence errors and exhausted retries stop the connection.
The caller must establish a new session after transport failure. In-flight
commands are never automatically replayed on another connection at level 1.

Run the local TCP fault tests with `cargo test --test unit test_erl1` and
`cargo test --test integration recovery::`. The LIO ERL1 job also forwards a READ through a
loopback proxy that corrupts one data segment and checks the retransmission.

## Concurrency

Parallel I/O is just parallel `execute_with_ctx` calls. The pool wires sequence numbers and per-request routing.

```rust
use futures::future::try_join_all;

let jobs = (0..8).map(|_| {
    let pool = pool.clone();
    async move {
        pool.execute_with_ctx(tsih, cid, move |env| {
            /* build state machine */
        })
        .await
    }
});

try_join_all(jobs).await?;
```

## Client structure

* `Pool` owns the session registry, login, logout, and shutdown.
* `Session` owns command execution, session counters, and connection recovery.
* `ClientConnection` routes responses by ITT and handles connection lifecycle and NOP exchanges.
* The internal `Transport` owns TCP, complete-PDU framing, socket timeouts, and serialized writes.

The existing `Pool::execute_with_ctx` entry point delegates to the session.
`pool.session(tsih)?` returns an `Arc<Session>` for calling
`session.execute_with_ctx(cid, build)` directly, without holding a registry lock.
`Session`, `Connection`, and `ExecuteEnv` remain available through
`client::pool_sessions`; their implementation lives in `client::session`.

## Troubleshooting

* Stuck ITTs usually mean broken finality rules. `ScsiDataIn` is final only when `F=1 && S=1`; `ScsiCommandResponse` is always final; `R2T` is never final.
* Unsolicited `NOP-In` requires a pool-bound connection.
* `WRITE` may use ImmediateData for small payloads and R2T windows for the rest.

## CI

* Unit tests
* Separate Loom concurrency models
* Integration matrix for `tgt`, `LIO/targetcli`, and `TrueNAS SCALE`
* Integration test binary is built once and reused across target jobs

Run the concurrency models separately:

```bash
RUSTFLAGS="--cfg iscsi_loom" CARGO_TARGET_DIR=target/loom \
  cargo test --locked --release --test loom
```

The models exercise ITT allocation, connection poisoning, ordered CmdSN
submission, abort after ITT reuse, StatSN wraparound, duplicate status and
shared recovery probes. Loom models the atomic operations in the status
window, including slot reuse. The reader owns the receipt and retry maps.
Incoming replies use the 32-bit ITT as a direct index. The low byte selects
one of 256 roots. Collisions use up to three more byte-indexed pages.
Only registration and removal copy affected pages. Each local handle also
carries a 64-bit generation so a stale drop or abort cannot remove a new
registration of the same ITT. The generation is local and is never sent
to the target.

### Benchmarking

Run `bash ci/bench.sh` for a short smoke test with Docker. It creates a
private 128 MiB TGT disk on a random loopback port and removes it on exit.
Use `ISCSI_BENCH_FULL=1 bash ci/bench.sh` for the timed client suite
(about 5 hours 27 minutes). Both overwrite the first 64 MiB. Never point the
benchmark at an existing disk.

**Actions → Benchmarks → Run workflow** runs the full suite on disposable Linux
runners. PRs, pushes and release tags never run benchmarks. Each request size
runs in a separate job. Allow about 2 hours 44 minutes
plus setup per plain job, including fio. The client and fio use the same
runner and disk within each job. Up to three jobs measure I/O concurrently.
The client uses at most two Tokio workers. On multi-CPU hosts the benchmark
processes leave one logical CPU outside their affinity masks. Kernel threads
and interrupts may still use it. Each benchmark VM has two vCPUs.
LIO and TrueNAS benchmarks use a private TAP interface with vhost-net.
LIO retains a separate NIC for package installation. The benchmark
connects directly to the VM.

Each workload uses one connection, 4, 64 or 256 KiB requests and queue
depth 1, 8 or 32. Each worker issues its next request after completion.
Full runs warm up for 5 seconds and measure three 180-second trials, including
the time to drain outstanding requests. The summary shows the median of
each metric across trials. The 64 MiB working set can fit in cache.
Results measure the whole I/O path and do not establish durable disk speed.

* `WRITE` borrows the precomputed payload via `WriteCtx::from_slice`.
  The caller keeps the buffer alive until the operation completes.
  Immediate data and Data-Out segments use vectored writes.
* `READ_VERIFIED` checks contents after the latency timer stops. Verification
  is included in throughput. `READ` checks length only.
* `READ_SEGMENTED` returns the ordered Data-In views and checks their total
  length without joining them. Compare it with `READ` at the same queue depth
  and request size. Both paths offer the previous result for reuse.
* `FIO_READ` and `FIO_WRITE` use open-iscsi and direct libaio on the same
  plain target after the client disconnects. They provide a system baseline.
  Kernel request splitting, caching and payload generation can differ.
* CPU is process time divided by wall time (100% per core). Allocation
  counts include reallocations, Tokio and the harness. Counting adds an
  atomic operation per allocation to the benchmark binary only.

The **Client vs fio** table reports `(client MiB/s / fio MiB/s - 1) × 100`
for matching READ and WRITE trials. Positive values mean higher client
throughput. READ_VERIFIED, READ_SEGMENTED and profiles without fio are excluded.

Open **Summary → Benchmark comparison** for IOPS, MiB/s, p50/p99 latency,
CPU and allocations per operation. CI retains raw CSV trials in
`iscsi-bench-<profile>-<bytes>-<sha>` artifacts for 30 days. Comparisons use
the previous successful Benchmarks run on `main`. Shared runner variability makes
these deltas advisory.

### Parser fuzzing

```bash
rustup toolchain install nightly --profile minimal --component rust-src
cargo install cargo-fuzz --version 0.13.2 --locked
python3 fuzz/seeds.py
cargo +nightly fuzz run pdu -- -runs=25000 -max_len=4096
cargo +nightly fuzz run login -- -runs=25000 -max_len=4096
```

The PDU target exercises BHS decoding, Data-In payload boundaries and sense
data. The login target parses NUL-separated key/value pairs. Replay a crash
with `cargo +nightly fuzz run <target> <artifact-path>`.

## Roadmap

Done:

* CRC32C digests
* Vectored Data-Out, single-segment READ buffer reuse, parser fuzzing and CI benchmarks
* Pool-first API
* SendTargets discovery
* REPORT LUNS, INQUIRY VPD, MODE SENSE
* MC/S and basic connection recovery
* ERL1 for ordered sessions, including Data/R2T, Status, DataACK and R-Data SNACKs
* Mutual CHAP
* LOGICAL UNIT RESET and coordinated task cleanup across connections
* Explicit ABORT TASK for pending READ, WRITE and TEST UNIT READY commands
* UNMAP with multiple ranges and WRITE SAME(10/16) with a single pattern block

Next:

* ERL2 connection recovery and task reassignment
* TLS/TCP when target supports it

## Contributing

We use DCO and require a CLA before the first PR. See `CONTRIBUTING.md`, `legal/CLA-INDIVIDUAL.md`, and `legal/CLA-ENTITY.md`.

Before sending changes:

```bash
cargo fmt --all
cargo clippy --tests --benches -- -D warnings
cargo test
```

## License

AGPL-3.0-or-later. See [LICENSE-AGPL-3.0.md](./LICENSE-AGPL-3.0.md).

Commercial licensing is not available yet. For future proprietary licensing, contact [u7743837492@gmail.com](mailto:u7743837492@gmail.com).
