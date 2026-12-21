// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Per-connection receive framing. Only the read loop owns the socket.

use std::{io, sync::Arc};

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, BufReader},
    net::tcp::OwnedReadHalf,
};
use tracing::debug;

use super::watchdog::{IoWatch, Side};
use crate::{
    cfg::{config::Config, enums::Digest},
    models::{
        common::{BasicHeaderSegment, HEADER_LEN},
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
    /// The transport verified and consumed the Data-In header digest.
    pub(crate) header_verified: bool,
}

/// Routing information decoded while framing the PDU.
pub(in crate::client) struct IncomingPdu {
    pub itt: Itt,
    pub unsolicited_nop: bool,
    pub pdu: RawPdu,
}

/// Payloads at least this large get a dedicated allocation that can become
/// the caller's buffer; smaller ones are split off a shared scratch buffer.
const OWNED_FRAME_MIN: usize = 4096;

/// Slack allowed past the payload for padding (up to 3) and a DataDigest (4).
const FRAME_TRAILER_MAX: usize = 8;

/// Largest frame kept for reuse: 256 KiB of data plus its trailer.
const OWNED_FRAME_MAX: usize = 256 * 1024 + FRAME_TRAILER_MAX;

fn recyclable_size(size: usize) -> bool {
    (OWNED_FRAME_MIN..=OWNED_FRAME_MAX).contains(&size)
}

/// Pool of receive frames handed back by READ callers, keyed by capacity.
///
/// Exact capacities keep BytesMut::freeze on its unshared Vec path.
/// At most 32 buffers of 256 KiB plus digests per connection.
#[derive(Debug, Default)]
pub(in crate::client) struct ReadBuffers(crate::client::recycle::RecyclePool<BytesMut>);

impl ReadBuffers {
    pub(in crate::client) fn put(&self, mut data: Vec<u8>) {
        if !Self::reusable(data.len(), data.capacity()) {
            return;
        }
        data.resize(data.capacity(), 0);
        self.store(BytesMut::from(Bytes::from(data)));
    }

    pub(in crate::client) fn put_segment(&self, data: Bytes) {
        // Cloned or static views must never cause a copy just to fill the pool.
        let Ok(buf) = data.try_into_mut() else {
            return;
        };
        // Capacity includes any padding and DataDigest stripped from the view.
        if Self::reusable(buf.len(), buf.capacity()) {
            self.store(buf);
        }
    }

    fn reusable(len: usize, capacity: usize) -> bool {
        capacity - len <= FRAME_TRAILER_MAX && recyclable_size(capacity)
    }

    fn store(&self, mut buf: BytesMut) {
        buf.clear();
        self.0.put(buf.capacity() as u32, buf);
    }

    pub(in crate::client) fn take(&self, size: usize) -> Option<BytesMut> {
        if !recyclable_size(size) {
            return None;
        }
        self.0.take(size as u32)
    }
}

pub(in crate::client) struct PduReader<R = OwnedReadHalf> {
    reader: BufReader<R>,
    scratch: BytesMut,
    read_buffers: Arc<ReadBuffers>,
    header_digest: bool,
    data_digest: bool,
    erl1: bool,
    watch: Arc<IoWatch>,
}

impl<R: AsyncRead + Unpin> PduReader<R> {
    // Batch short responses, but keep the copied prefix small. Once drained,
    // BufReader reads large remaining payloads directly into scratch.
    const READ_AHEAD: usize = 1024;

    pub(in crate::client) fn new(
        socket: R,
        cfg: &Config,
        watch: Arc<IoWatch>,
        read_buffers: Arc<ReadBuffers>,
    ) -> Self {
        Self {
            reader: BufReader::with_capacity(Self::READ_AHEAD, socket),
            scratch: BytesMut::new(),
            read_buffers,
            header_digest: cfg.login.integrity.header_digest == Digest::CRC32C,
            data_digest: cfg.login.integrity.data_digest == Digest::CRC32C,
            erl1: cfg.login.recovery.error_recovery_level == 1,
            watch,
        }
    }

    /// Consume one frame, retaining any prefetched bytes for the next header.
    pub(in crate::client) async fn read_pdu(&mut self) -> Result<IncomingPdu> {
        #[cfg(feature = "profiling-puffin")]
        profiling::scope!("read_pdu");
        let mut bhs = [0; HEADER_LEN];
        self.watch
            .guard("read header", Side::Read, self.reader.read_exact(&mut bhs))
            .await?;

        let header = Pdu::from_bhs_bytes(&mut bhs)?;
        debug!("RECV BHS: {header:?}");
        let itt = header.get_initiator_task_tag();
        let unsolicited_nop =
            itt == Itt::RESERVED.into() && matches!(header, Pdu::NopInResponse(_));
        let data_in = matches!(header, Pdu::ScsiDataIn(_));
        let ahs_len = header.get_ahs_length_bytes();
        let digest_len = header.get_header_diggest(self.header_digest);
        let body_len = header.total_length_bytes() - HEADER_LEN
            + header.get_data_diggest(self.data_digest);

        // Verify the header before using the advertised data length for I/O.
        // Login responses report zero digest length even when CRC is negotiated.
        self.scratch.clear();
        let header_verified = data_in && ahs_len == 0 && digest_len != 0;
        if header_verified {
            self.verify_detached_header_digest(&bhs).await?;
        } else if self.erl1 && digest_len != 0 {
            self.verify_inline_header_digest(&bhs, ahs_len, digest_len)
                .await?;
        }
        // A detached digest has already been consumed from the socket.
        let size = if header_verified {
            body_len
        } else {
            body_len + digest_len
        };
        let payload = self.read_payload(size, data_in).await?;
        Ok(IncomingPdu {
            itt,
            unsolicited_nop,
            pdu: RawPdu {
                header: bhs,
                payload,
                header_verified,
            },
        })
    }

    /// Read and check the digest of an AHS-less Data-In header on its own, so
    /// it stays out of the allocation returned to the caller.
    async fn verify_detached_header_digest(
        &mut self,
        bhs: &[u8; HEADER_LEN],
    ) -> Result<()> {
        let mut crc = [0; size_of::<u32>()];
        self.watch
            .guard(
                "read header digest",
                Side::Read,
                self.reader.read_exact(&mut crc),
            )
            .await?;
        anyhow::ensure!(
            crc32c::crc32c(bhs).to_le_bytes() == crc,
            "HeaderDigest mismatch"
        );
        Ok(())
    }

    /// ERL1 must not trust a corrupt header's lengths, so read the AHS and
    /// header digest into scratch and check them before the payload. They
    /// remain at the front of scratch, i.e. of the returned payload.
    async fn verify_inline_header_digest(
        &mut self,
        bhs: &[u8; HEADER_LEN],
        ahs_len: usize,
        digest_len: usize,
    ) -> Result<()> {
        self.read_until(ahs_len + digest_len, "read header digest")
            .await?;
        let (ahs, digest) = self.scratch.split_at(ahs_len);
        anyhow::ensure!(
            crc32c::crc32c_append(crc32c::crc32c(bhs), ahs).to_le_bytes() == digest,
            "HeaderDigest mismatch"
        );
        Ok(())
    }

    /// Read the rest of the frame (`size` bytes counting anything already in
    /// scratch) and detach it as the payload.
    async fn read_payload(&mut self, size: usize, data_in: bool) -> Result<Bytes> {
        if size == 0 {
            return Ok(Bytes::new());
        }
        // ERL1 may have already read the AHS and header digest into scratch.
        if self.scratch.is_empty()
            && data_in
            && let Some(buf) = self.read_buffers.take(size)
        {
            self.scratch = buf;
        }
        self.read_until(size, "read payload").await?;
        // Transfer large buffers outright so a single Data-In can become
        // the caller's Vec without sharing storage with the next frame.
        Ok(if size >= OWNED_FRAME_MIN {
            std::mem::take(&mut self.scratch).freeze()
        } else {
            self.scratch.split().freeze()
        })
    }

    async fn read_until(&mut self, size: usize, label: &'static str) -> Result<()> {
        let buf = &mut self.scratch;
        if buf.len() >= size {
            return Ok(());
        }
        let missing = size - buf.len();
        buf.reserve(missing);
        let read = async {
            let mut limited = (&mut self.reader).take(missing as u64);
            while limited.limit() != 0 {
                if limited.read_buf(buf).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            Ok(())
        };
        self.watch.guard(label, Side::Read, read).await
    }
}
