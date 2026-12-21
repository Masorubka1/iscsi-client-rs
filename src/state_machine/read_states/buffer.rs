// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Storage for ordered, verified Data-In payloads.

use anyhow::{Result, ensure};
use bytes::Bytes;

use crate::models::{data::response::ScsiDataIn, data_fromat::PduResponse};

/// Accumulates verified data in order and can rewind to an ERL1 DataACK.
pub trait ReadBuffer: Default + Send + Sync {
    /// What the READ returns once complete.
    type Output;

    /// Append the payload of the next in-order Data-In.
    ///
    /// `requested` is the READ's expected transfer length; `done` is set when
    /// this PDU also carries the final status.
    fn append(
        &mut self,
        pdu: PduResponse<ScsiDataIn>,
        requested: usize,
        done: bool,
    ) -> Result<()>;

    /// Bytes accumulated so far, i.e. the next expected buffer offset.
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop everything after the first `acknowledged` bytes so a recovery
    /// R-Data SNACK can resume from the last DataACK.
    fn truncate(&mut self, acknowledged: usize) -> Result<()>;

    fn finish(self) -> Self::Output;
}

/// The default READ accumulator keeps the original Vec API.
pub type ContiguousBuffer = Vec<u8>;

/// Copy `data` onto the end, reserving the whole READ on first use.
pub(super) fn append_slice(buffer: &mut ContiguousBuffer, data: &[u8], requested: usize) {
    if buffer.is_empty() && !data.is_empty() {
        buffer.reserve(requested);
    }
    buffer.extend_from_slice(data);
}

impl ReadBuffer for ContiguousBuffer {
    type Output = Vec<u8>;

    fn append(
        &mut self,
        pdu: PduResponse<ScsiDataIn>,
        requested: usize,
        done: bool,
    ) -> Result<()> {
        let data = pdu.data()?;
        // A complete first PDU can transfer its allocation even if status arrives
        // separately.
        if self.is_empty() && !data.is_empty() && (done || data.len() == requested) {
            *self = pdu.into_data()?;
        } else {
            append_slice(self, data, requested);
        }
        Ok(())
    }

    fn len(&self) -> usize {
        Vec::len(self)
    }

    fn truncate(&mut self, acknowledged: usize) -> Result<()> {
        ensure!(acknowledged <= self.len(), "missing acknowledged data");
        Vec::truncate(self, acknowledged);
        Ok(())
    }

    fn finish(self) -> Self::Output {
        self
    }
}

/// Ordered views into the original receive buffers.
#[derive(Debug, Default)]
pub struct SegmentedBuffer {
    parts: Vec<Bytes>,
    len: usize,
}

impl super::ReadCtx<'_, SegmentedBuffer> {
    /// Reuse a previous segmented READ's vector and offer its uniquely owned
    /// frames to the connection. Other outstanding Bytes views remain valid.
    pub fn with_buffer(mut self, mut previous: Vec<Bytes>) -> Self {
        self.link.conn.recycle_read_segments(&mut previous);
        if self.rt.acc.parts.is_empty() {
            self.rt.acc.parts = previous;
        }
        self
    }
}

impl From<ContiguousBuffer> for SegmentedBuffer {
    fn from(data: ContiguousBuffer) -> Self {
        if data.is_empty() {
            return Self::default();
        }
        Self {
            len: data.len(),
            parts: vec![data.into()],
        }
    }
}

impl ReadBuffer for SegmentedBuffer {
    type Output = Vec<Bytes>;

    fn append(&mut self, pdu: PduResponse<ScsiDataIn>, _: usize, _: bool) -> Result<()> {
        let data = pdu.into_segment()?;
        if !data.is_empty() {
            self.len += data.len();
            self.parts.push(data);
        }
        Ok(())
    }

    fn len(&self) -> usize {
        self.len
    }

    fn truncate(&mut self, acknowledged: usize) -> Result<()> {
        ensure!(acknowledged <= self.len, "missing acknowledged data");
        // DataACK always identifies a whole Data-In boundary. Validate before dropping
        // views.
        let mut len = self.len;
        let mut keep = self.parts.len();
        while len > acknowledged {
            keep -= 1;
            len -= self.parts[keep].len();
        }
        ensure!(len == acknowledged, "DataACK splits a segment");
        self.parts.truncate(keep);
        self.len = len;
        Ok(())
    }

    fn finish(self) -> Self::Output {
        self.parts
    }
}
