// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::Result;
use iscsi_client_rs::scsi_cdb::{Unmap, WriteSame10, WriteSame16};

#[test]
fn write_same_encodes_the_destination_count() -> Result<()> {
    assert_eq!(
        WriteSame10::new(0x12345678, 0xabcd)?.control(1).as_bytes(),
        &[0x41, 0, 0x12, 0x34, 0x56, 0x78, 0, 0xab, 0xcd, 1]
    );
    assert_eq!(
        WriteSame16::new(0x0102030405060708, 0x12345678)?.build(),
        [
            0x93, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x12, 0x34, 0x56, 0x78, 0, 0
        ]
    );
    Ok(())
}

#[test]
fn unmap_lengths_cover_only_their_respective_fields() -> Result<()> {
    let cmd = Unmap::new(&[(0x0102030405060708, 0x12345678), (u64::MAX, 1)])?.control(7);
    assert_eq!(cmd.as_bytes(), &[0x42, 0, 0, 0, 0, 0, 0, 0, 40, 7]);
    let (cdb, data) = cmd.build();
    assert_eq!(&cdb[10..], &[0; 6]);
    assert_eq!(
        data,
        [
            0, 38, 0, 32, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x12, 0x34, 0x56, 0x78, 0,
            0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 1, 0, 0, 0, 0,
        ]
    );
    Ok(())
}

#[test]
fn invalid_ranges_are_rejected_before_io() -> Result<()> {
    assert!(WriteSame10::new(42, 0).is_err());
    assert!(WriteSame16::new(42, 0).is_err());
    assert!(WriteSame10::new(u32::MAX, 2).is_err());
    assert!(WriteSame16::new(u64::MAX, 2).is_err());
    assert!(Unmap::new(&[]).is_err());
    assert!(Unmap::new(&[(42, 0)]).is_err());
    assert!(Unmap::new(&[(u64::MAX, 2)]).is_err());
    let ranges = vec![(42, 1); 4096];
    assert!(Unmap::new(&ranges).is_err());
    assert_eq!(Unmap::new(&ranges[..4095])?.build().1.len(), 65528);
    Ok(())
}
