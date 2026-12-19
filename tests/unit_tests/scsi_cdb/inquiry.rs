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
