// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{any::type_name, fmt, marker::PhantomData, ops::Deref};

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use crc32c::crc32c_append;
use zerocopy::{
    BigEndian, FromBytes as ZFromBytes, Immutable, IntoBytes, KnownLayout, U32,
};

use crate::{
    cfg::{config::Config, enums::Digest},
    client::pdu_connection::FromBytes,
    models::{
        common::{BasicHeaderSegment, Builder, HEADER_LEN, SendingData},
        opcode::{BhsOpcode, Opcode},
    },
};

/// Only the data segment failed verification. The header has already passed.
#[derive(Debug, thiserror::Error)]
#[error("{0}: DataDigest mismatch")]
pub(crate) struct DataDigestMismatch(&'static str);

/// A marker trait for types that can be used with zerocopy and are suitable for
/// iSCSI PDUs.
pub trait ZeroCopyType: KnownLayout + Immutable + IntoBytes + ZFromBytes {}

#[inline]
pub(crate) fn pad_len(n: usize) -> usize {
    (4 - (n % 4)) % 4
}

#[inline]
fn crc32c_of_parts(parts: &[&[u8]]) -> u32 {
    let mut acc = 0u32;
    for p in parts {
        if !p.is_empty() {
            acc = crc32c_append(acc, p);
        }
    }
    acc
}

#[inline]
fn crc32c_with_padding(parts: &[&[u8]], pad: usize) -> u32 {
    let mut acc = crc32c_of_parts(parts);
    if pad != 0 {
        let zeros = [0u8; 3];
        acc = crc32c_append(acc, &zeros[..pad]);
    }
    acc
}

#[inline]
fn compute_header_digest(bhs: &[u8], ahs: &[u8]) -> u32 {
    crc32c_with_padding(&[bhs, ahs], pad_len(ahs.len()))
}

#[inline]
pub(crate) fn compute_data_digest(data: &[u8]) -> u32 {
    crc32c_with_padding(&[data], pad_len(data.len()))
}

/// A type alias for a PDU request, which uses a mutable `BytesMut` body.
pub type PduRequest<T> = PDUWithData<T, BytesMut>;
/// A type alias for a PDU response, which uses an immutable `Bytes` body.
pub type PduResponse<T> = PDUWithData<T, Bytes>;

/// A generic container for an iSCSI Protocol Data Unit (PDU).
///
/// This struct holds the PDU's header, payload (data), and digest information.
/// It is generic over the body type, allowing it to be used for both requests
/// (with a mutable body) and responses (with an immutable body).
#[derive(PartialEq)]
pub struct PDUWithData<T, Body = Bytes> {
    /// The raw buffer for the Basic Header Segment (BHS).
    pub header_buf: [u8; HEADER_LEN],
    payload: Body,

    enable_header_digest: bool,
    enable_data_digest: bool,
    allocated_header_diggest: bool,
    /// The optional header digest value.
    pub header_digest: Option<U32<BigEndian>>,
    /// The optional data digest value.
    pub data_digest: Option<U32<BigEndian>>,

    phase: BuilderPhase,

    _marker: PhantomData<T>,
}

/// Tracks which part of the payload is currently being built.
///
/// AHS must be written *before* any Data-Segment bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuilderPhase {
    Ahs,
    Data,
}

impl<T, Body: Clone> Clone for PDUWithData<T, Body> {
    fn clone(&self) -> Self {
        Self {
            header_buf: self.header_buf,
            payload: self.payload.clone(),
            enable_header_digest: self.enable_header_digest,
            enable_data_digest: self.enable_data_digest,
            allocated_header_diggest: self.allocated_header_diggest,
            header_digest: self.header_digest,
            data_digest: self.data_digest,
            phase: self.phase,
            _marker: PhantomData,
        }
    }
}

impl<T> Builder for PDUWithData<T, BytesMut>
where T: BasicHeaderSegment + SendingData + FromBytes + ZeroCopyType
{
    type Body = Bytes;
    type Header = [u8; HEADER_LEN];

    /// On the first call, if HeaderDigest is enabled, reserve exactly one
    /// 4-byte slot for it right before DATA; then append DATA and update
    /// DataSegmentLength.
    fn append_data(&mut self, more: &[u8]) -> anyhow::Result<()> {
        // Once we start writing data, AHS cannot be appended any more.
        self.phase = BuilderPhase::Data;

        let hd_len = self
            .header_view()
            .context("uninitialized header")?
            .get_header_diggest(self.enable_header_digest);
        if !self.allocated_header_diggest && hd_len != 0 {
            self.payload.extend_from_slice(&[0u8; 4][..hd_len]);
        }
        self.allocated_header_diggest = true;

        if !more.is_empty() {
            self.payload.extend_from_slice(more);
            // increment DataSegmentLength ONLY by DATA bytes
            let old = self
                .header_view()
                .context("header_view failed")?
                .get_data_length_bytes();
            let new_len = old.saturating_add(more.len()) as u32;
            self.header_view_mut()
                .context("header_view_mut failed")?
                .set_data_length_bytes(new_len);
        }
        Ok(())
    }

    /// Finalize and return the already-laid-out body as Bytes.
    /// Ensures HeaderDigest slot exists (even for zero DATA), appends pad(DATA)
    /// and DataDigest.
    fn build(
        &mut self,
        max_recv_data_segment_length: usize,
    ) -> Result<(Self::Header, Self::Body)> {
        let (opcode, ahs_len, data_len, hd_len, dd_len) = {
            let enable_hd = self.enable_header_digest;
            let enable_dd = self.enable_data_digest;

            let h = self
                .header_view_mut()
                .context("building without header_buf")?;
            let opcode = h.get_opcode()?.opcode;
            // WRITE and Data-Out choose F based on the remaining sequence.
            if !matches!(opcode, Opcode::ScsiCommandReq | Opcode::ScsiDataOut) {
                h.set_final_bit();
            }
            let ahs_len = h.get_ahs_length_bytes();
            let data_len = h.get_data_length_bytes();
            let hd_len = h.get_header_diggest(enable_hd); // 0 or 4
            let dd_len = h.get_data_diggest(enable_dd); // 0 or 4
            (opcode, ahs_len, data_len, hd_len, dd_len)
        };

        if data_len > max_recv_data_segment_length {
            bail!(
                "MaxRecvDataSegmentLength({max_recv_data_segment_length}) < \
                 data_len({data_len})"
            );
        }

        // compute pads
        let ahs_pad = pad_len(ahs_len);
        let data_pad = pad_len(data_len);
        self.append_data(&[])?; // Allocate place for crc32 header
        self.payload.extend_from_slice(&[0u8; 4][..data_pad]);

        if hd_len != 0 && opcode != Opcode::LoginReq {
            let hd = compute_header_digest(&self.header_buf, self.additional_header()?);
            self.header_digest = Some(U32::<BigEndian>::new(hd));
            self.payload
                .get_mut(0..hd_len)
                .context("failed to get slice for crc in payload")?
                .copy_from_slice(&hd.to_le_bytes());
        }

        // current payload should be: [AHS][padAHS][HD?][DATA]
        // we now append [padDATA][DD?] (exactly once)
        if dd_len != 0 && opcode != Opcode::LoginReq {
            let dd = compute_data_digest(self.data()?);
            self.data_digest = Some(U32::<BigEndian>::new(dd));
            self.payload.extend_from_slice(&dd.to_le_bytes());
        }

        let expected = ahs_len + ahs_pad + hd_len + data_len + data_pad + dd_len;
        let actual = self.payload.len();
        if actual != expected {
            bail!(
                "payload size mismatch: actual={}, expected={} (ahs={} padAHS={} hd={} \
                 data={} padDATA={} dd={})",
                actual,
                expected,
                ahs_len,
                ahs_pad,
                hd_len,
                data_len,
                data_pad,
                dd_len
            );
        }

        let body = self.payload.clone();
        Ok((self.header_buf, body.freeze()))
    }
}

impl<T> PDUWithData<T, Bytes> {
    pub(crate) fn opcode(&self) -> Result<Opcode> {
        Ok(BhsOpcode::from_header(&self.header_buf)?.opcode)
    }

    pub(crate) fn header_digest_consumed(&mut self) {
        self.enable_header_digest = false;
    }

    /// Creates a new `PDUWithData` instance from a header slice and
    /// configuration.
    pub fn from_header_slice(header_buf: [u8; HEADER_LEN], cfg: &Config) -> Self {
        Self {
            header_buf,
            payload: Bytes::new(),
            enable_header_digest: cfg.login.integrity.header_digest == Digest::CRC32C,
            header_digest: None,
            allocated_header_diggest: false,
            enable_data_digest: cfg.login.integrity.data_digest == Digest::CRC32C,
            data_digest: None,
            phase: BuilderPhase::Data,
            _marker: PhantomData,
        }
    }
}

impl<T> PDUWithData<T, BytesMut> {
    /// Creates a new `PDUWithData` request instance with a mutable body.
    pub fn new_request(header_buf: [u8; HEADER_LEN], cfg: &Config) -> Self {
        Self {
            header_buf,
            payload: BytesMut::new(),
            enable_header_digest: cfg.login.integrity.header_digest == Digest::CRC32C,
            header_digest: None,
            allocated_header_diggest: false,
            enable_data_digest: cfg.login.integrity.data_digest == Digest::CRC32C,
            data_digest: None,
            phase: BuilderPhase::Ahs,
            _marker: PhantomData,
        }
    }

    /// Prepend Additional Header Segments (AHS) to the payload.
    ///
    /// AHS bytes are inserted at the head of the payload buffer, *before*
    /// any HeaderDigest placeholder and Data-Segment bytes that have already
    /// been appended via [`Builder::append_data`].  The `total_ahs_length`
    /// field in the BHS is updated accordingly.
    ///
    /// # Errors
    ///
    /// Returns an error if the header view cannot be obtained.
    pub fn append_ahs(&mut self, ahs: &[u8]) -> anyhow::Result<()>
    where T: BasicHeaderSegment + FromBytes + ZeroCopyType {
        anyhow::ensure!(
            self.phase == BuilderPhase::Ahs,
            "cannot append AHS after data has been written"
        );
        if ahs.is_empty() {
            return Ok(());
        }
        let ahs_len = self
            .header_view()
            .context("header_view failed in append_ahs")?
            .get_ahs_length_bytes();
        let new_total = ahs_len + ahs.len();
        self.header_view_mut()
            .context("header_view_mut failed in append_ahs")?
            .set_ahs_length_bytes(new_total as u8);

        // Insert AHS bytes at the front, before any HD placeholder + data.
        let mut new_payload = BytesMut::with_capacity(ahs.len() + self.payload.len());
        new_payload.extend_from_slice(ahs);
        new_payload.unsplit(std::mem::replace(&mut self.payload, BytesMut::new()));
        self.payload = new_payload;
        Ok(())
    }

    /// Parses the PDU payload from a mutable buffer, verifying digests.
    pub fn parse_with_buff_mut(&mut self, mut buf: BytesMut) -> Result<()>
    where T: BasicHeaderSegment + FromBytes + ZeroCopyType {
        let tn = type_name::<T>();
        let h = self.header_view().context("parsing without header_buf")?;

        let ahs_len = h.get_ahs_length_bytes();
        let hd_len = h.get_header_diggest(self.enable_header_digest);
        let data_len = h.get_data_length_bytes();
        let dd_len = h.get_data_diggest(self.enable_data_digest);

        let ahs_pad = pad_len(ahs_len);
        let data_pad = pad_len(data_len);

        let need = ahs_len + ahs_pad + hd_len + data_len + data_pad + dd_len;
        if buf.len() < need {
            bail!("{tn}: buffer too small: have {}, need {}", buf.len(), need);
        }

        if buf.len() > need {
            buf.truncate(need);
        }

        self.payload = buf;

        let payload: &[u8] = &self.payload;

        let mut off = ahs_len + ahs_pad;

        self.header_digest = if self.enable_header_digest {
            let expected_slice = payload[off..off + hd_len].try_into()?;
            let hd = u32::from_le_bytes(expected_slice);
            off += hd_len;
            Some(U32::<BigEndian>::new(hd))
        } else {
            None
        };

        off += data_len + data_pad;

        self.data_digest = if self.enable_data_digest {
            let expected_slice = payload[off..off + dd_len].try_into()?;
            let dd = u32::from_le_bytes(expected_slice);
            Some(U32::<BigEndian>::new(dd))
        } else {
            None
        };

        if self.enable_header_digest {
            let want = compute_header_digest(&self.header_buf, self.additional_header()?);
            if self.header_digest.map(|x| x.get()) != Some(want) {
                bail!("{tn}: HeaderDigest mismatch");
            }
        }
        if self.enable_data_digest {
            let data = self.data()?;
            let want = compute_data_digest(data);
            if !data.is_empty() && self.data_digest.map(|x| x.get()) != Some(want) {
                return Err(DataDigestMismatch(tn).into());
            }
        }

        Ok(())
    }

    /// Parses the PDU payload from a reference to a mutable buffer.
    pub fn parse_with_buff_ref(&mut self, buf: &BytesMut) -> Result<()>
    where T: BasicHeaderSegment + FromBytes + ZeroCopyType {
        self.parse_with_buff_mut(buf.clone())
    }
}

impl<T, B> PDUWithData<T, B>
where
    T: BasicHeaderSegment,
    B: Deref<Target = [u8]>,
{
    /// Returns an immutable view of the PDU's header.
    #[inline]
    pub fn header_view(&self) -> Result<&T>
    where T: FromBytes + ZeroCopyType {
        T::ref_from_bytes(self.header_buf.as_slice())
            .map_err(|e| anyhow::anyhow!("{}", e))
    }

    /// Returns a mutable view of the PDU's header.
    #[inline]
    pub fn header_view_mut(&mut self) -> Result<&mut T>
    where T: FromBytes + ZeroCopyType {
        T::mut_from_bytes(self.header_buf.as_mut_slice())
            .map_err(|e| anyhow::anyhow!("{}", e))
    }

    /// Returns a slice of the Additional Header Segment (AHS).
    pub fn additional_header(&self) -> Result<&[u8]>
    where T: FromBytes + ZeroCopyType {
        let ahs_size = self.header_view()?.get_ahs_length_bytes();
        Ok(&self.payload[0..ahs_size])
    }

    /// Returns a slice of the PDU's data segment.
    pub fn data(&self) -> Result<&[u8]>
    where T: FromBytes + ZeroCopyType {
        self.payload
            .get(self.data_range()?)
            .context("failed to get slice payload")
    }

    fn data_range(&self) -> Result<std::ops::Range<usize>>
    where T: FromBytes + ZeroCopyType {
        let header = self.header_view()?;
        let ahs_len = header.get_ahs_length_bytes();
        let hd = header.get_header_diggest(self.enable_header_digest);
        let data_len = header.get_data_length_bytes();
        let total = ahs_len + pad_len(ahs_len) + hd;
        Ok(total..total + data_len)
    }

    /// Rebinds the PDU to a different header type.
    pub fn rebind_pdu<U>(self) -> anyhow::Result<PDUWithData<U, B>>
    where U: BasicHeaderSegment {
        Ok(PDUWithData::<U, B> {
            header_buf: self.header_buf,
            payload: self.payload,
            enable_header_digest: self.enable_header_digest,
            header_digest: self.header_digest,
            allocated_header_diggest: self.allocated_header_diggest,
            enable_data_digest: self.enable_data_digest,
            data_digest: self.data_digest,
            phase: self.phase,
            _marker: PhantomData,
        })
    }
}

impl<T> PDUWithData<T, Bytes>
where T: BasicHeaderSegment + FromBytes + ZeroCopyType
{
    /// Keep a view of the verified segment, excluding any framing.
    pub(crate) fn into_segment(self) -> Result<Bytes> {
        let range = self.data_range()?;
        anyhow::ensure!(range.end <= self.payload.len(), "truncated data segment");
        if range == (0..self.payload.len()) {
            return Ok(self.payload);
        }
        Ok(self.payload.slice(range))
    }

    pub(crate) fn into_data(self) -> Result<Vec<u8>> {
        let range = self.data_range()?;
        if range.start != 0 {
            return Ok(self.into_segment()?.into());
        }
        anyhow::ensure!(range.end <= self.payload.len(), "truncated data segment");
        // Convert before trimming padding and DataDigest to avoid promoting
        // uniquely owned Bytes to shared storage.
        let mut data: Vec<u8> = self.payload.into();
        data.truncate(range.end);
        Ok(data)
    }

    /// Parses the PDU payload from an immutable buffer, verifying digests.
    pub fn parse_with_buff(&mut self, buf: &Bytes) -> Result<()> {
        self.parse_owned(buf.clone())
    }

    pub(crate) fn parse_owned(&mut self, buf: Bytes) -> Result<()> {
        let tn = type_name::<T>();

        let h = self.header_view().context("parsing without header_buf")?;

        let ahs_len = h.get_ahs_length_bytes();
        let hd_len = h.get_header_diggest(self.enable_header_digest);
        let data_len = h.get_data_length_bytes();
        let dd_len = h.get_data_diggest(self.enable_data_digest);

        let ahs_pad = pad_len(ahs_len);
        let data_pad = pad_len(data_len);

        let need = ahs_len + ahs_pad + hd_len + data_len + data_pad + dd_len;
        if buf.len() < need {
            bail!("{tn}: buffer too small: have {}, need {}", buf.len(), need);
        }

        self.payload = buf;
        let buf = &self.payload;

        let mut off = 0usize;
        off += ahs_len + ahs_pad;

        self.header_digest = if hd_len != 0 {
            let hd = u32::from_le_bytes(buf[off..off + hd_len].try_into()?);
            off += hd_len;
            Some(U32::<BigEndian>::new(hd))
        } else {
            None
        };

        off += data_len + data_pad;

        self.data_digest = if dd_len != 0 {
            let dd = u32::from_le_bytes(buf[off..off + dd_len].try_into()?);
            Some(U32::<BigEndian>::new(dd))
        } else {
            None
        };

        if hd_len != 0 {
            let want = compute_header_digest(&self.header_buf, self.additional_header()?);
            if self.header_digest.map(|x| x.get()) != Some(want) {
                bail!("{tn}: HeaderDigest mismatch");
            }
        }
        if dd_len != 0 {
            let data = self.data()?;
            let want = crc32c_append(0, &buf[off - data_len - data_pad..off]);
            if !data.is_empty() && self.data_digest.map(|x| x.get()) != Some(want) {
                return Err(DataDigestMismatch(tn).into());
            }
        }
        Ok(())
    }
}

/// A helper struct for providing a debug representation of a byte slice in
/// hexadecimal format.
struct HexPreview<'a>(&'a [u8]);

impl fmt::Debug for HexPreview<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MAX: usize = 128;
        let data = self.0;
        if data.len() <= MAX {
            write!(f, "{}", hex::encode(data))
        } else {
            write!(
                f,
                "{}...({} bytes total)",
                hex::encode(&data[..MAX]),
                data.len()
            )
        }
    }
}

impl<
    T: BasicHeaderSegment + FromBytes + ZeroCopyType + fmt::Debug,
    B: Deref<Target = [u8]>,
> fmt::Debug for PDUWithData<T, B>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct(type_name::<T>());
        if let Ok(hdr) = self.header_view() {
            s.field("header", &format_args!("{:?}", hdr));
        } else {
            s.field("header_buf", &self.header_buf);
        }
        if let Ok(data) = self.data() {
            s.field("data", &HexPreview(data));
        } else {
            s.field("payload", &HexPreview(&self.payload));
        }
        if let Some(hd) = &self.header_digest {
            s.field("header_digest", &hd.get());
        }
        if let Some(dd) = &self.data_digest {
            s.field("data_digest", &dd.get());
        }
        s.finish()
    }
}
