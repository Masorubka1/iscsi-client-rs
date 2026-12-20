//! TCP transport for sending and receiving complete iSCSI PDUs.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

pub mod codec;
mod timeout;

use std::{
    io::{self, IoSlice},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use timeout::io_with_timeout;
pub(super) use timeout::is_timeout_error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    cfg::{config::Config, enums::Digest},
    models::{
        common::{BasicHeaderSegment, HEADER_LEN},
        data_fromat::{compute_data_digest, pad_len},
        identifiers::Itt,
        parse::Pdu,
    },
};

/// Represents a raw, unparsed iSCSI PDU (Protocol Data Unit).
///
/// This structure contains the raw bytes of an iSCSI PDU split into header and
/// payload sections. The PDU format follows the iSCSI RFC specification with a
/// fixed-size Basic Header Segment (BHS) and a variable-length payload that may
/// contain Additional Header Segments, data, and digests.
#[derive(Debug, Clone)]
pub(crate) struct RawPdu {
    /// Basic Header Segment - exactly 48 bytes according to iSCSI specification
    ///
    /// Contains the fundamental PDU information including opcode, flags,
    /// lengths, sequence numbers, and other protocol-specific fields.
    pub(crate) header: [u8; HEADER_LEN],
    /// Variable-length payload section
    ///
    /// May contain Additional Header Segments (AHS), padding, Header Digest
    /// (HD), data payload, padding, and Data Digest (DD) depending on PDU
    /// type and configuration.
    pub(crate) payload: Bytes,
}

/// Routing information decoded while framing the PDU.
pub(super) struct IncomingPdu {
    pub itt: Itt,
    pub unsolicited_nop: bool,
    pub pdu: RawPdu,
}

const OWNED_FRAME_MIN: usize = 4096;

/// Exact capacities keep BytesMut::freeze on its unshared Vec path.
/// At most 32 buffers of 256 KiB plus digests per connection.
#[derive(Debug, Default)]
pub(super) struct ReadBuffers(std::sync::Mutex<Vec<BytesMut>>);

impl ReadBuffers {
    pub(super) fn put(&self, mut data: Vec<u8>) {
        // into_data truncates up to two CRC32C words from a block-aligned frame.
        if data.capacity() - data.len() > 8
            || !(OWNED_FRAME_MIN..=256 * 1024 + 8).contains(&data.capacity())
        {
            return;
        }
        let Ok(mut buffers) = self.0.try_lock() else {
            return;
        };
        if buffers.len() == 32 {
            // Evict the oldest size when the workload changes.
            buffers.remove(0);
        }
        data.resize(data.capacity(), 0);
        let mut buf = BytesMut::from(Bytes::from(data));
        buf.clear();
        buffers.push(buf);
    }

    pub(super) fn take(&self, size: usize) -> Option<BytesMut> {
        let mut buffers = self.0.try_lock().ok()?;
        let i = buffers.iter().rposition(|buf| buf.capacity() == size)?;
        Some(buffers.swap_remove(i))
    }
}

/// Owns the socket and its framing rules. Session state and response routing
/// belong to the connection using this transport.
#[derive(Debug)]
pub(super) struct Transport {
    pub(super) read_buffers: std::sync::OnceLock<ReadBuffers>,
    reader: Mutex<OwnedReadHalf>,
    writer: Mutex<OwnedWriteHalf>,
    timeout: Duration,
    header_digest: bool,
    data_digest: bool,
    erl1: bool,
    cancel: CancellationToken,
}

impl Transport {
    pub(super) async fn connect(cfg: &Config, cancel: CancellationToken) -> Result<Self> {
        let stream = io_with_timeout(
            "connect",
            TcpStream::connect(&cfg.login.transport.target_address),
            cfg.runtime.timeout_connection,
            &cancel,
        )
        .await?;
        stream.set_nodelay(true)?;
        let (reader, writer) = stream.into_split();
        Ok(Self {
            read_buffers: Default::default(),
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            timeout: cfg.runtime.timeout_connection,
            header_digest: cfg.login.integrity.header_digest == Digest::CRC32C,
            erl1: cfg.login.recovery.error_recovery_level == 1,
            data_digest: cfg.login.integrity.data_digest == Digest::CRC32C,
            cancel,
        })
    }

    /// Reads exactly one PDU, retaining any following PDU in the TCP stream.
    pub(super) async fn read_pdu(&self, scratch: &mut BytesMut) -> Result<IncomingPdu> {
        #[cfg(feature = "profiling-puffin")]
        profiling::scope!("read_pdu");
        let mut bhs = [0; HEADER_LEN];
        let mut reader = self.reader.lock().await;
        io_with_timeout(
            "read header",
            reader.read_exact(&mut bhs),
            self.timeout,
            &self.cancel,
        )
        .await?;

        // Read into spare capacity, keeping the BHS out of the owned payload.
        scratch.clear();
        if self.erl1 && self.header_digest && bhs[0] & 0x3f != 0x23 {
            let end = 4 * usize::from(bhs[4]);
            self.read_until(&mut reader, scratch, end + 4, "read header digest")
                .await?;
            anyhow::ensure!(
                crc32c::crc32c_append(crc32c::crc32c(&bhs), &scratch[..end])
                    .to_le_bytes()
                    == scratch[end..],
                "HeaderDigest mismatch"
            );
        }
        let header = Pdu::from_bhs_bytes(&mut bhs)?;
        debug!("RECV BHS: {header:?}");
        let itt = header.get_initiator_task_tag();
        let unsolicited_nop =
            itt == Itt::RESERVED.into() && matches!(header, Pdu::NopInResponse(_));
        let data_length = header.total_length_bytes();
        let data_digest_length = if data_length > HEADER_LEN {
            header.get_data_diggest(self.data_digest)
        } else {
            0
        };
        let total_length = data_length
            + header.get_header_diggest(self.header_digest)
            + data_digest_length;
        let size = total_length - HEADER_LEN;
        let payload = if size == 0 {
            Bytes::new()
        } else {
            // ERL1 may have already read the AHS and header digest into scratch.
            if scratch.is_empty()
                && matches!(header, Pdu::ScsiDataIn(_))
                && let Some(buf) =
                    self.read_buffers.get().and_then(|pool| pool.take(size))
            {
                *scratch = buf;
            }
            self.read_until(&mut reader, scratch, size, "read payload")
                .await?;
            // Transfer large buffers outright so a single Data-In can become
            // the caller's Vec without sharing storage with the next frame.
            if size >= OWNED_FRAME_MIN {
                std::mem::take(scratch).freeze()
            } else {
                scratch.split().freeze()
            }
        };
        Ok(IncomingPdu {
            itt,
            unsolicited_nop,
            pdu: RawPdu {
                header: bhs,
                payload,
            },
        })
    }

    /// Keeps the header and payload under one write lock so concurrent PDUs
    /// cannot interleave on the wire.
    pub(super) async fn write_pdu(
        &self,
        mut header: [u8; HEADER_LEN],
        mut data: &[u8],
        ack: Option<&AtomicU32>,
    ) -> Result<()> {
        let mut writer = self.writer.lock().await;
        // The task may have queued before another exchange advanced ExpStatSN.
        // Refresh it under the socket lock without copying the data segment.
        let mut digest = None;
        if let Some(ack) = ack {
            let current = ack.load(Ordering::SeqCst).to_be_bytes();
            if header[28..32] != current {
                header[28..32].copy_from_slice(&current);
                if self.header_digest {
                    let ahs = usize::from(header[4]) * 4;
                    anyhow::ensure!(
                        data.len() >= ahs + 4,
                        "missing outgoing HeaderDigest"
                    );
                    digest = Some((
                        ahs,
                        crc32c::crc32c_append(crc32c::crc32c(&header), &data[..ahs])
                            .to_le_bytes(),
                    ));
                }
            }
        }
        if let Some((ahs, crc)) = digest {
            let extra = &data[..ahs];
            data = &data[ahs + 4..];
            self.write_parts(&mut writer, &[&header, extra, &crc, data])
                .await
        } else if data.is_empty() {
            io_with_timeout(
                "write header",
                writer.write_all(&header),
                self.timeout,
                &self.cancel,
            )
            .await
        } else {
            self.write_parts(&mut writer, &[&header, data]).await
        }
    }

    /// Data-Out has no AHS. Borrow the original WRITE buffer through the
    /// entire send, including partial writes, padding and optional digests.
    pub(super) async fn write_data_out(
        &self,
        mut header: [u8; HEADER_LEN],
        data: &[u8],
        ack: Option<&AtomicU32>,
    ) -> Result<()> {
        let pad = pad_len(data.len());
        let mut trailer = [0; 7];
        let mut end = pad;
        if self.data_digest {
            end += 4;
            trailer[pad..end].copy_from_slice(&compute_data_digest(data).to_le_bytes());
        }
        let mut writer = self.writer.lock().await;
        if let Some(ack) = ack {
            header[28..32].copy_from_slice(&ack.load(Ordering::SeqCst).to_be_bytes());
        }
        let digest = self
            .header_digest
            .then(|| crc32c::crc32c(&header).to_le_bytes());
        self.write_parts(
            &mut writer,
            &[
                &header,
                digest.as_ref().map_or(&[], |d| d.as_slice()),
                data,
                &trailer[..end],
            ],
        )
        .await
    }

    async fn write_parts<const N: usize>(
        &self,
        writer: &mut OwnedWriteHalf,
        parts: &[&[u8]; N],
    ) -> Result<()> {
        let send = async {
            let mut slices = parts.map(IoSlice::new);
            let mut remaining = slices.as_mut_slice();
            while !remaining.is_empty() {
                let sent = writer.write_vectored(remaining).await?;
                if sent == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                IoSlice::advance_slices(&mut remaining, sent);
            }
            Ok(())
        };
        io_with_timeout("write PDU", send, self.timeout, &self.cancel).await
    }

    pub(super) async fn half_close_writes(&self) -> Result<()> {
        self.writer.lock().await.shutdown().await?;
        Ok(())
    }

    async fn read_until(
        &self,
        reader: &mut OwnedReadHalf,
        buf: &mut BytesMut,
        size: usize,
        label: &'static str,
    ) -> Result<()> {
        if buf.len() >= size {
            return Ok(());
        }
        let missing = size - buf.len();
        buf.reserve(missing);
        let read = async {
            let mut limited = reader.take(missing as u64);
            while limited.limit() != 0 {
                if limited.read_buf(buf).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            Ok(())
        };
        io_with_timeout(label, read, self.timeout, &self.cancel).await
    }
}
