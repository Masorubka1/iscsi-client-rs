// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    io::{self, IoSlice},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use anyhow::Result;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpStream, tcp::OwnedWriteHalf},
    sync::Mutex,
};

use super::{
    reader::{PduReader, ReadBuffers},
    timeout::io_with_timeout,
    watchdog::{IoWatch, Side},
};
use crate::{
    cfg::{config::Config, enums::Digest},
    client::cancellation::Cancellation,
    models::{
        common::{BasicHeaderSegment, HEADER_LEN},
        data_fromat::{compute_data_digest, pad_len},
        parse::Pdu,
    },
};

/// A PDU split around its recomputed header digest.
struct Redigested<'a> {
    ahs: &'a [u8],
    digest: [u8; 4],
    rest: &'a [u8],
}

/// Shared write half and pool of receive buffers returned by READ callers.
#[derive(Debug)]
pub(in crate::client) struct Transport {
    pub(in crate::client) read_buffers: Arc<ReadBuffers>,
    writer: Mutex<OwnedWriteHalf>,
    watch: Arc<IoWatch>,
    header_digest: bool,
    data_digest: bool,
}

impl Transport {
    pub(in crate::client) async fn connect(
        cfg: &Config,
        cancel: Arc<Cancellation>,
    ) -> Result<(Self, PduReader)> {
        let stream = io_with_timeout(
            "connect",
            TcpStream::connect(&cfg.login.transport.target_address),
            cfg.runtime.timeout_connection,
            &cancel,
        )
        .await?;
        stream.set_nodelay(true)?;
        // The watchdog keeps its own handle to the socket so it can shut it
        // down, waking blocked I/O, while the halves are in use.
        let stream = stream.into_std()?;
        let control = stream.try_clone()?;
        let stream = TcpStream::from_std(stream)?;

        let watch = Arc::new(IoWatch::new(cfg.runtime.timeout_connection, cancel));
        tokio::spawn(watch.clone().run(control));

        let (reader, writer) = stream.into_split();
        let read_buffers = Arc::new(ReadBuffers::default());
        let reader = PduReader::new(reader, cfg, watch.clone(), read_buffers.clone());
        let transport = Self {
            read_buffers,
            writer: Mutex::new(writer),
            watch,
            header_digest: cfg.login.integrity.header_digest == Digest::CRC32C,
            data_digest: cfg.login.integrity.data_digest == Digest::CRC32C,
        };
        Ok((transport, reader))
    }

    pub(in crate::client) async fn writer(
        &self,
    ) -> tokio::sync::MutexGuard<'_, OwnedWriteHalf> {
        self.writer.lock().await
    }

    /// Keeps the header and payload under one write lock so concurrent PDUs
    /// cannot interleave on the wire.
    pub(in crate::client) async fn write_pdu(
        &self,
        writer: &mut OwnedWriteHalf,
        mut header: [u8; HEADER_LEN],
        data: &[u8],
        exp_stat_sn: Option<&AtomicU32>,
    ) -> Result<()> {
        // The task may have queued before another exchange advanced ExpStatSN.
        // Refresh it under the socket lock without copying the data segment.
        if let Some(exp_stat_sn) = exp_stat_sn
            && let Some(redigested) =
                self.refresh_header(&mut header, data, exp_stat_sn)?
        {
            let Redigested { ahs, digest, rest } = redigested;
            return self
                .write_parts(writer, &[&header, ahs, &digest, rest])
                .await;
        }
        if data.is_empty() {
            self.watch
                .guard("write header", Side::Write, writer.write_all(&header))
                .await
        } else {
            self.write_parts(writer, &[&header, data]).await
        }
    }

    /// Store the current ExpStatSN in `header`. `data` holds everything after
    /// the BHS as already encoded, so if a header digest is present it is now
    /// stale: return the pieces needed to send a recomputed one instead.
    fn refresh_header<'a>(
        &self,
        header: &mut [u8; HEADER_LEN],
        data: &'a [u8],
        exp_stat_sn: &AtomicU32,
    ) -> Result<Option<Redigested<'a>>> {
        let mut pdu = Pdu::from_bhs_bytes(header)?;
        let digest_len = pdu.get_header_diggest(self.header_digest);
        let changed = pdu.refresh_exp_stat_sn(exp_stat_sn.load(Ordering::SeqCst))?;
        if !changed || digest_len == 0 {
            return Ok(None);
        }
        let ahs_len = pdu.get_ahs_length_bytes();
        anyhow::ensure!(
            data.len() >= ahs_len + digest_len,
            "missing outgoing HeaderDigest"
        );
        let (ahs, rest) = data.split_at(ahs_len);
        let digest = crc32c::crc32c_append(crc32c::crc32c(header), ahs).to_le_bytes();
        Ok(Some(Redigested {
            ahs,
            digest,
            rest: &rest[digest_len..],
        }))
    }

    /// SCSI commands and Data-Out without AHS borrow the WRITE buffer through
    /// the entire send, including partial writes, padding and optional
    /// digests.
    pub(in crate::client) async fn write_scsi(
        &self,
        writer: &mut OwnedWriteHalf,
        mut header: [u8; HEADER_LEN],
        data: &[u8],
        exp_stat_sn: Option<&AtomicU32>,
    ) -> Result<()> {
        // Up to 3 padding bytes followed by an optional 4-byte data digest.
        let pad = pad_len(data.len());
        let mut trailer = [0; 7];
        let mut end = pad;
        if self.data_digest && !data.is_empty() {
            end += 4;
            trailer[pad..end].copy_from_slice(&compute_data_digest(data).to_le_bytes());
        }
        if let Some(exp_stat_sn) = exp_stat_sn {
            Pdu::from_bhs_bytes(&mut header)?
                .refresh_exp_stat_sn(exp_stat_sn.load(Ordering::SeqCst))?;
        }
        let digest = self
            .header_digest
            .then(|| crc32c::crc32c(&header).to_le_bytes());
        self.write_parts(
            writer,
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
        self.watch.guard("write PDU", Side::Write, send).await
    }

    pub(in crate::client) async fn half_close_writes(&self) -> Result<()> {
        self.writer.lock().await.shutdown().await?;
        Ok(())
    }
}
