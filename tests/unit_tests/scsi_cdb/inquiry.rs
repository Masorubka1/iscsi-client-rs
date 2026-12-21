// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use iscsi_client_rs::scsi_cdb::responses::inquiry::*;

#[test]
fn parse_std_inquiry_min() {
    // Minimal 36-byte standard INQUIRY (EVPD=0)
    let mut b = [0u8; 36];
    b[0] = 0x00; // DT=0x00 disk
    b[1] = 0x00;
    b[2] = 0x06; // SPC-4-ish
    b[3] = 0x02; // RDF=2
    b[4] = 31; // n-4 bytes after byte4
    b[8..16].copy_from_slice(b"LIO-ORG ");
    b[16..32].copy_from_slice(b"TCMU device     ");
    b[32..36].copy_from_slice(b"0020");
    let s = parse_inquiry_standard(&b).expect("valid inquiry response");
    assert_eq!(s.device_type, 0x00);
    assert_eq!(s.vendor_id, "LIO-ORG");
    assert_eq!(s.product_id, "TCMU device");
    assert_eq!(s.product_rev, "0020");
}

#[test]
fn parse_vpd_supported() {
    // PQ/DT = disk, page=0x00, len=3, payload: 0x00,0x80,0x83
    let b = [0x00, 0x00, 0x00, 0x03, 0x00, 0x80, 0x83];
    let mut buf = Vec::new();
    buf.extend_from_slice(&b);
    let pages = parse_vpd_supported_pages(&buf).expect("valid inquiry response");
    assert_eq!(pages, vec![0x00, 0x80, 0x83]);
}

#[test]
fn parse_vpd_device_id_basic() {
    // One ASCII T10 descriptor (code_set=ASCII=0x02, id_type=vendor-specific=0x00)
    // desc: b0=0x02, b1=assoc=0, id_type=0 -> 0x00, len=4, id="ABCD"
    let mut payload = vec![0x02, 0x00, 0x00, 0x04];
    payload.extend_from_slice(b"ABCD");
    // Wrap VPD header: PQ/DT, page=0x83, len=payload.len()
    let mut buf = vec![0x00, 0x83, 0x00, payload.len() as u8];
    buf.extend_from_slice(&payload);
    let v = parse_vpd_device_id(&buf).expect("valid inquiry response");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].identifier, "ABCD");
    assert_eq!(v[0].code_set, 0x02);
    assert_eq!(v[0].id_type, 0x00);
}

#[test]
fn standard_inquiry_fields_are_independent() -> anyhow::Result<()> {
    let mut buf = [0; 36];
    for byte in u8::MIN..=u8::MAX {
        buf[0] = byte;
        buf[1] = byte;
        buf[3] = byte;
        let info = parse_inquiry_standard(&buf)?;
        assert_eq!(info.peripheral_qualifier, byte >> 5);
        assert_eq!(info.device_type, byte & 31);
        assert_eq!(info.rmb, byte >= 128);
        assert_eq!(info.response_data_format, byte & 15);
    }
    assert_eq!(
        parse_inquiry_standard(&buf)?.device_type_str(),
        "Unknown/Reserved"
    );
    buf[0] = 0xa5;
    assert_eq!(parse_inquiry_standard(&buf)?.device_type_str(), "CD/DVD");
    assert!(parse_inquiry_standard(&buf[..35]).is_err());
    Ok(())
}

#[test]
fn vpd_designators_mask_protocol_and_ignore_reserved_byte() -> anyhow::Result<()> {
    let page = [
        0, 0x83, 0, 18, 0x53, 0xe8, 0xff, 2, 0xc3, 0xa9, 0x01, 0x13, 0, 2, 0xde, 0xad,
        0x0f, 0x00, 0, 2, 0x00, 0xff,
    ];
    let ids = parse_vpd_device_id(&page)?;
    assert_eq!(ids.len(), 3);
    assert_eq!(ids[0].identifier, "é");
    assert_eq!(ids[0].code_set, 3);
    assert!(ids[0].piv);
    assert_eq!(ids[0].association, 2);
    assert_eq!(ids[0].id_type, 8);
    assert_eq!(ids[1].identifier, "DEAD");
    assert_eq!(ids[2].identifier, "00FF");
    assert!(parse_vpd_device_id(&page[..page.len() - 1]).is_err());
    Ok(())
}
