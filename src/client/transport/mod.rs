//! TCP transport for sending and receiving complete iSCSI PDUs.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

pub mod codec;
mod timeout;

use std::{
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

/// Owns the socket and its framing rules. Session state and response routing
/// belong to the connection using this transport.
#[derive(Debug)]
pub(super) struct Transport {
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
        scratch.clear();
        scratch.resize(HEADER_LEN, 0);
        let mut reader = self.reader.lock().await;
        self.read_exact(&mut reader, &mut scratch[..HEADER_LEN], "read header")
            .await?;

        // Validate the header before trusting its ITT or DataSegmentLength.
        // Without markers a corrupt header cannot be resynchronized safely.
        let mut prefix = HEADER_LEN;
        if self.erl1 && self.header_digest && scratch[0] & 0x3f != 0x23 {
            let end = HEADER_LEN + 4 * usize::from(scratch[4]);
            prefix = end + 4;
            scratch.resize(prefix, 0);
            self.read_exact(
                &mut reader,
                &mut scratch[HEADER_LEN..],
                "read header digest",
            )
            .await?;
            anyhow::ensure!(
                crc32c::crc32c(&scratch[..end]).to_le_bytes() == scratch[end..],
                "HeaderDigest mismatch"
            );
        }
        let header = Pdu::from_bhs_bytes(&mut scratch[..HEADER_LEN])?;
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
        scratch.resize(total_length, 0);
        if total_length > prefix {
            self.read_exact(&mut reader, &mut scratch[prefix..], "read payload")
                .await?;
        }

        let mut header = [0; HEADER_LEN];
        header.copy_from_slice(&scratch[..HEADER_LEN]);
        let bytes = scratch.split_to(total_length).freeze();
        Ok(IncomingPdu {
            itt,
            unsolicited_nop,
            pdu: RawPdu {
                header,
                payload: bytes.slice(HEADER_LEN..),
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
        self.write_all(&mut writer, &header, "write header").await?;
        if let Some((ahs, crc)) = digest {
            if ahs > 0 {
                self.write_all(&mut writer, &data[..ahs], "write AHS")
                    .await?;
            }
            self.write_all(&mut writer, &crc, "write header digest")
                .await?;
            data = &data[ahs + 4..];
        }
        if !data.is_empty() {
            self.write_all(&mut writer, data, "write data").await?;
        }
        Ok(())
    }

    pub(super) async fn half_close_writes(&self) -> Result<()> {
        self.writer.lock().await.shutdown().await?;
        Ok(())
    }

    async fn read_exact(
        &self,
        reader: &mut OwnedReadHalf,
        buf: &mut [u8],
        label: &'static str,
    ) -> Result<()> {
        io_with_timeout(label, reader.read_exact(buf), self.timeout, &self.cancel)
            .await?;
        Ok(())
    }

    async fn write_all(
        &self,
        writer: &mut OwnedWriteHalf,
        buf: &[u8],
        label: &'static str,
    ) -> Result<()> {
        io_with_timeout(label, writer.write_all(buf), self.timeout, &self.cancel).await
    }
}
