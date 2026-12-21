// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::{Result, bail};
use zerocopy::{
    FromBytes, Immutable, KnownLayout, TryFromBytes, byteorder::big_endian::U16,
};

use crate::scsi_cdb::VpdPage;

bitflags::bitflags! {
    struct PeripheralFlags: u8 {
        const QUALIFIER = 0b1110_0000;
        const DEVICE_TYPE = 0b0001_1111;
    }

    struct InquiryFlags: u8 {
        const REMOVABLE_MEDIA = 1 << 7;
    }

    struct ResponseFlags: u8 {
        const FORMAT = 0x0f;
    }

    struct ProtocolFlags: u8 {
        const CODE_SET = 0x0f;
    }

    struct DesignatorFlags: u8 {
        const PROTOCOL_ID_VALID = 1 << 7;
        const ASSOCIATION = 0b0011_0000;
        const TYPE = 0x0f;
    }
}

/// Extract the bit field selected by `mask`, shifted down to bit 0.
const fn field(byte: u8, mask: u8) -> u8 {
    (byte & mask) >> mask.trailing_zeros()
}

/// Identifier encoding in a Device Identification VPD descriptor.
#[repr(u8)]
#[derive(Debug, TryFromBytes)]
pub enum CodeSet {
    Binary = 1,
    Ascii = 2,
    Utf8 = 3,
}

impl CodeSet {
    fn decode(code: u8, data: &[u8]) -> String {
        match Self::try_read_from_bytes(&[code]) {
            Ok(Self::Ascii) => trim_ascii(data),
            Ok(Self::Utf8) => String::from_utf8_lossy(data).trim().to_string(),
            Ok(Self::Binary) | Err(_) => hex_bytes(data),
        }
    }
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout)]
struct StandardHeader {
    peripheral: u8,
    flags: u8,
    version: u8,
    format: u8,
    additional_length: u8,
    reserved: [u8; 3],
    vendor: [u8; 8],
    product: [u8; 16],
    revision: [u8; 4],
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout)]
struct VpdHeader {
    peripheral: u8,
    page: u8,
    length: U16,
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout)]
struct DesignatorHeader {
    protocol: u8,
    flags: u8,
    reserved: u8,
    length: u8,
}

/// Standard INQUIRY response data structure
///
/// Represents the parsed response from a standard SCSI INQUIRY command
/// (EVPD=0). Contains basic device information including device type, vendor
/// identification, and other fundamental characteristics as defined by the SCSI
/// standard.
#[derive(Debug, Clone)]
pub struct InquiryStandard {
    /// Peripheral qualifier (bits 7-5 of byte 0) - indicates device connection
    /// status
    pub peripheral_qualifier: u8,
    /// Device type (bits 4-0 of byte 0) - indicates the type of SCSI device
    pub device_type: u8,
    /// Removable Media Bit (byte 1 bit 7) - true if device has removable media
    pub rmb: bool,
    /// SCSI version (byte 2) - indicates supported SCSI standard version
    pub version: u8,
    /// Response data format (low nibble of byte 3) - format of the inquiry data
    pub response_data_format: u8,
    /// Additional length (byte 4) - number of additional bytes of inquiry data
    pub additional_length: u8,
    /// Vendor identification string (bytes 8-15) - 8 ASCII characters
    pub vendor_id: String,
    /// Product identification string (bytes 16-31) - 16 ASCII characters
    pub product_id: String,
    /// Product revision level (bytes 32-35) - 4 ASCII characters
    pub product_rev: String,
}

/// Peripheral device types recognized by the standard INQUIRY decoder.
#[repr(u8)]
#[derive(Debug, TryFromBytes)]
pub enum PeripheralDeviceType {
    DirectAccess = 0x00,
    SequentialAccess = 0x01,
    Printer = 0x02,
    Processor = 0x03,
    Worm = 0x04,
    CdDvd = 0x05,
    Scanner = 0x06,
    OpticalMemory = 0x07,
    MediumChanger = 0x08,
    Communications = 0x09,
    StorageArrayController = 0x0C,
    EnclosureServices = 0x0D,
    ReducedBlock = 0x0E,
    OpticalCard = 0x0F,
    ObjectStorage = 0x11,
    Automation = 0x12,
}

impl InquiryStandard {
    pub fn device_type_str(&self) -> &'static str {
        use PeripheralDeviceType::*;
        match PeripheralDeviceType::try_read_from_bytes(&[self.device_type]) {
            Ok(DirectAccess) => "Direct-access block (disk)",
            Ok(SequentialAccess) => "Sequential-access (tape)",
            Ok(Printer) => "Printer (obsolete)",
            Ok(Processor) => "Processor",
            Ok(Worm) => "WORM",
            Ok(CdDvd) => "CD/DVD",
            Ok(Scanner) => "Scanner (obsolete)",
            Ok(OpticalMemory) => "Optical memory",
            Ok(MediumChanger) => "Medium changer",
            Ok(Communications) => "Communications",
            Ok(StorageArrayController) => "Storage array controller",
            Ok(EnclosureServices) => "Enclosure services",
            Ok(ReducedBlock) => "RBC",
            Ok(OpticalCard) => "Optical card",
            Ok(ObjectStorage) => "Object-based storage",
            Ok(Automation) => "Automation/Drive Interface",
            Err(_) => "Unknown/Reserved",
        }
    }
}

/// Parse a Standard INQUIRY (EVPD=0) response (minimum 36 bytes).
pub fn parse_inquiry_standard(buf: &[u8]) -> Result<InquiryStandard> {
    let (header, _) = StandardHeader::ref_from_prefix(buf)
        .map_err(|_| anyhow::anyhow!("INQUIRY buffer too short: {}", buf.len()))?;

    let flags = InquiryFlags::from_bits_retain(header.flags);
    Ok(InquiryStandard {
        peripheral_qualifier: field(header.peripheral, PeripheralFlags::QUALIFIER.bits()),
        device_type: field(header.peripheral, PeripheralFlags::DEVICE_TYPE.bits()),
        rmb: flags.contains(InquiryFlags::REMOVABLE_MEDIA),
        version: header.version,
        response_data_format: field(header.format, ResponseFlags::FORMAT.bits()),
        additional_length: header.additional_length,
        vendor_id: trim_ascii(&header.vendor),
        product_id: trim_ascii(&header.product),
        product_rev: trim_ascii(&header.revision),
    })
}

fn vpd_payload(buf: &[u8], expected: VpdPage) -> Result<&[u8]> {
    let (header, payload) = VpdHeader::ref_from_prefix(buf)
        .map_err(|_| anyhow::anyhow!("VPD buffer too short: {}", buf.len()))?;
    if header.page != u8::from(expected) {
        bail!(
            "expected VPD page 0x{:02X}, got 0x{:02X}",
            u8::from(expected),
            header.page
        );
    }
    let len = usize::from(header.length.get());
    payload.get(..len).ok_or_else(|| {
        anyhow::anyhow!(
            "VPD truncated: header says {} bytes, have {}",
            len,
            payload.len()
        )
    })
}

/// VPD 0x00 — Supported VPD Pages
pub fn parse_vpd_supported_pages(buf: &[u8]) -> Result<Vec<u8>> {
    let payload = vpd_payload(buf, VpdPage::SupportedPages)?;
    Ok(payload.to_vec()) // each byte is a page code
}

/// VPD 0x80 — Unit Serial Number (ASCII, space-padded)
pub fn parse_vpd_unit_serial(buf: &[u8]) -> Result<String> {
    let payload = vpd_payload(buf, VpdPage::UnitSerial)?;
    Ok(trim_ascii(payload))
}

/// VPD 0x83 — Device Identification (simplified)
///
/// We parse a list of Identification Descriptors with minimal fields:
/// - code_set (low 4 bits of byte0)
/// - piv (byte1 bit7)
/// - association (byte1 bits5..4)
/// - id_type (byte1 low 4 bits)
/// - identifier (as String: ASCII/UTF-8 decoded; otherwise hex)
///
/// Device identification descriptor from VPD page 0x83
///
/// Represents a single device identification descriptor that provides
/// unique identification information for a SCSI device. Multiple descriptors
/// may be present in the Device Identification VPD page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdDescriptor {
    /// Code set (bits 3-0 of byte 0) - encoding format of the identifier
    pub code_set: u8,
    /// Protocol Identifier Valid (PIV) bit - indicates if protocol identifier
    /// is valid
    pub piv: bool,
    /// Association (bits 5-4 of byte 1) - what the identifier is associated
    /// with
    pub association: u8,
    /// Identifier type (bits 3-0 of byte 1) - type of identifier
    pub id_type: u8,
    /// The actual identifier string - format depends on code_set and id_type
    pub identifier: String,
}

pub fn parse_vpd_device_id(buf: &[u8]) -> Result<Vec<DeviceIdDescriptor>> {
    let mut payload = vpd_payload(buf, VpdPage::DeviceId)?;
    let mut out = Vec::new();
    while let Ok((header, rest)) = DesignatorHeader::ref_from_prefix(payload) {
        let Some((id, remaining)) = rest.split_at_checked(usize::from(header.length))
        else {
            // Keep complete descriptors when the final descriptor is truncated.
            break;
        };
        let code_set = field(header.protocol, ProtocolFlags::CODE_SET.bits());
        let flags = DesignatorFlags::from_bits_retain(header.flags);
        out.push(DeviceIdDescriptor {
            code_set,
            piv: flags.contains(DesignatorFlags::PROTOCOL_ID_VALID),
            association: field(header.flags, DesignatorFlags::ASSOCIATION.bits()),
            id_type: field(header.flags, DesignatorFlags::TYPE.bits()),
            identifier: CodeSet::decode(code_set, id),
        });
        payload = remaining;
    }
    Ok(out)
}

fn trim_ascii(bytes: &[u8]) -> String {
    let s: String = bytes
        .iter()
        .map(|&b| if b.is_ascii() { b as char } else { '?' })
        .collect();
    s.trim().to_string()
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{:02X}", b);
    }
    s
}
