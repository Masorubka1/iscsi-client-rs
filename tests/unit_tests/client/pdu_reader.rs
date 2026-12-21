// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use anyhow::Result;
use tokio::io::{AsyncRead, ReadBuf};

use crate::{
    cfg::config::Config,
    client::transport::{PduReader, ReadBuffers},
    models::{common::HEADER_LEN, opcode::Opcode},
};

struct Stream<'a> {
    bytes: &'a [u8],
    chunk: usize,
    reads: Vec<(usize, usize)>,
}

impl AsyncRead for Stream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = dst.remaining().min(self.chunk).min(self.bytes.len());
        let start = dst.filled().len();
        dst.put_slice(&self.bytes[..n]);
        self.reads
            .push((dst.filled()[start..].as_ptr() as usize, n));
        self.bytes = &self.bytes[n..];
        Poll::Ready(Ok(()))
    }
}

fn frame(tag: u32, data: &[u8], crc: bool) -> Vec<u8> {
    let mut header = [0; HEADER_LEN];
    header[0] = Opcode::ScsiDataIn as u8;
    header[1] = 0x80;
    header[5..8].copy_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
    header[16..20].copy_from_slice(&tag.to_be_bytes());
    let mut bytes = header.to_vec();
    if crc {
        bytes.extend_from_slice(&crc32c::crc32c(&header).to_le_bytes());
    }
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    if crc && !data.is_empty() {
        bytes.extend_from_slice(
            &crate::models::data_fromat::compute_data_digest(data).to_le_bytes(),
        );
    }
    bytes
}

#[tokio::test]
async fn coalesced_and_fragmented_pdus_keep_their_boundaries() -> Result<()> {
    for (profile, crc) in [("plain", false), ("crc", true)] {
        let cfg = Config::load_from_file(format!("tests/configs/tgt/{profile}.yaml"))?;
        let bytes = [
            frame(1, b"abc", crc),
            frame(2, b"", crc),
            frame(3, b"last", crc),
        ]
        .concat();
        for chunk in [1, 7, HEADER_LEN + 1, bytes.len()] {
            let mut stream = Stream {
                bytes: &bytes,
                chunk,
                reads: vec![],
            };
            let mut reader =
                PduReader::new(&mut stream, &cfg, Arc::default(), Arc::default());
            for (tag, data) in [(1, &b"abc"[..]), (2, &b""[..]), (3, &b"last"[..])] {
                let incoming = reader.read_pdu().await?;
                assert_eq!(incoming.itt.get(), tag);
                assert_eq!(incoming.pdu.header_verified, crc);
                let expected = frame(tag, data, crc);
                let start = HEADER_LEN + if crc { 4 } else { 0 };
                assert_eq!(incoming.pdu.payload, &expected[start..]);
            }
            if chunk == bytes.len() {
                assert_eq!(stream.reads.len(), 1);
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn large_payload_tail_is_read_directly_into_recycled_storage() -> Result<()> {
    let cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    let pool = Arc::new(ReadBuffers::default());
    let storage = vec![0; 65536];
    let start = storage.as_ptr() as usize;
    pool.put(storage);
    let data = vec![0xab; 65536];
    let bytes = [frame(1, &data, false), frame(2, b"next", false)].concat();
    let mut stream = Stream {
        bytes: &bytes,
        chunk: bytes.len(),
        reads: vec![],
    };
    let mut reader = PduReader::new(&mut stream, &cfg, Arc::default(), pool);
    let payload = reader.read_pdu().await?.pdu.payload;
    assert_eq!(payload.as_ptr() as usize, start);
    assert_eq!(payload, data);
    assert_eq!(reader.read_pdu().await?.pdu.payload, &b"next"[..]);
    let (ptr, len) = stream.reads[1];
    assert!(ptr >= start && len > data.len() / 2);
    assert_eq!(ptr + len, start + data.len());
    Ok(())
}

#[tokio::test]
async fn incomplete_payload_returns_eof() -> Result<()> {
    let cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    let mut bytes = frame(1, b"abcd", false);
    bytes.pop();
    let mut reader = PduReader::new(&bytes[..], &cfg, Arc::default(), Arc::default());
    let Err(error) = reader.read_pdu().await else {
        anyhow::bail!("accepted partial PDU")
    };
    assert_eq!(
        error.downcast::<io::Error>()?.kind(),
        io::ErrorKind::UnexpectedEof
    );
    Ok(())
}
