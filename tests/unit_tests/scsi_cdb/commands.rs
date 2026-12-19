// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use iscsi_client_rs::scsi_cdb::*;

#[test]
fn ten_byte_commands_mask_flags_and_pad_the_tail() {
    let lba = 0x1234_5678;
    let n = 0xabcd;
    let mut expected = [
        0x28, 0xf8, 0x12, 0x34, 0x56, 0x78, 0, 0xab, 0xcd, 1, 0, 0, 0, 0, 0, 0,
    ];
    let read = Read10::new(lba, n).flags(0xff).control(1);
    assert_eq!(read.as_bytes(), &expected[..10]);
    assert_eq!(read.build(), expected);
    expected[0] = 0x2a;
    expected[1] = 0xfa;
    assert_eq!(
        Write10::new(lba, n).flags(0xff).control(1).build(),
        expected
    );
    expected[0] = 0x53;
    expected[1] = 0xf0;
    assert_eq!(
        XdWriteRead10::new(lba, n).flags(0xff).control(1).build(),
        expected
    );
}

#[test]
fn sixteen_byte_commands_keep_high_lba_and_transfer_bits() {
    let lba = 0x0102_0304_0506_0708;
    let n = 0x90ab_cdef;
    let mut expected = [
        0x88, 0x18, 1, 2, 3, 4, 5, 6, 7, 8, 0x90, 0xab, 0xcd, 0xef, 0, 9,
    ];
    assert_eq!(
        Read16::new(lba, n).fua(true).dpo(true).control(9).build(),
        expected
    );
    expected[0] = 0x8a;
    expected[1] = 0xf0;
    assert_eq!(
        Write16::new(lba, n)
            .flags(0xff)
            .fua(false)
            .control(9)
            .build(),
        expected
    );
}

#[test]
fn capacity_uses_the_service_action_and_big_endian_length() {
    assert_eq!(
        ReadCapacity10::new().lba(42, true).as_bytes(),
        &[0x25, 0, 0, 0, 0, 42, 0, 0, 1, 0]
    );
    assert_eq!(
        ReadCapacity16::new().build(),
        [0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0]
    );
    assert_eq!(
        ReadCapacity16::new()
            .lba(1, true)
            .allocation_length(0x0123)
            .build(),
        [0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0x23, 1, 0]
    );
}

#[test]
fn discovery_commands_use_native_lengths() {
    assert_eq!(
        TestUnitReady::new().control(1).as_bytes(),
        &[0, 0, 0, 0, 0, 1]
    );
    assert_eq!(Inquiry::standard(96).as_bytes(), &[0x12, 0, 0, 0, 96, 0]);
    assert_eq!(
        Inquiry::vpd(VpdPage::DeviceId, 0x0123).as_bytes(),
        &[0x12, 1, 0x83, 1, 0x23, 0]
    );
    assert_eq!(
        ReportLuns::new(0x12345678).select(2).as_bytes(),
        &[0xa0, 0, 2, 0, 0, 0, 0x12, 0x34, 0x56, 0x78, 0, 0]
    );
}

#[test]
fn sense_flags_do_not_overlap_page_and_subpage() {
    assert_eq!(
        RequestSense::new(18).descriptor_format(true).as_bytes(),
        &[3, 1, 0, 0, 18, 0]
    );
    assert_eq!(
        ModeSense6::new(0xff, 32)
            .page_control(PageControl::Default)
            .subpage(2)
            .as_bytes(),
        &[0x1a, 8, 0xbf, 2, 32, 0]
    );
    assert_eq!(
        ModeSense10::new(8, 512)
            .long_lba(true)
            .disable_block_descriptors(false)
            .as_bytes(),
        &[0x5a, 0x10, 8, 0, 0, 0, 0, 2, 0, 0]
    );
}
