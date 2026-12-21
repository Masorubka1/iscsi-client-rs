// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use iscsi_client_rs::models::{
    command::{
        common::{ResponseCode, ScsiStatus, TaskAttribute},
        zero_copy::{RawResponseCode, RawScsiStatus, RawTaskAttribute},
    },
    login::status::{InitiatorErrorDetail, StatusClass, TargetErrorDetail},
    reject::reject_description::RejectReason,
    task_management::response::TaskManagementResponseCode,
};

#[test]
fn response_codes_preserve_every_wire_byte() -> anyhow::Result<()> {
    for byte in u8::MIN..=u8::MAX {
        let response = RawResponseCode::new_raw(byte).decode()?;
        let expected = match byte {
            0 => ResponseCode::CommandCompleted,
            1 => ResponseCode::TargetFailure,
            2..=127 => ResponseCode::Reserved(byte),
            128..=255 => ResponseCode::VendorSpecific(byte),
        };
        assert_eq!(response, expected);
        assert_eq!(u8::from(&response), byte);
        assert_eq!(RawResponseCode::from(response).raw(), byte);

        let status = RawScsiStatus::new_raw(byte).decode()?;
        assert_eq!(u8::from(&status), byte);
        assert_eq!(RawScsiStatus::from(status).raw(), byte);
    }
    assert_eq!(ScsiStatus::try_from(0x02)?, ScsiStatus::CheckCondition);
    assert_eq!(ScsiStatus::try_from(0xab)?, ScsiStatus::Other(0xab));
    Ok(())
}

#[test]
fn task_attribute_uses_only_low_three_bits() {
    for byte in u8::MIN..=u8::MAX {
        let attr = RawTaskAttribute::new(byte).decode();
        assert_eq!(attr, TaskAttribute::from(byte & 7));
        assert_eq!(u8::from(attr), byte & 7);
    }
}

#[test]
fn login_and_reject_preserve_unknown_codes_where_allowed() -> anyhow::Result<()> {
    for byte in u8::MIN..=u8::MAX {
        assert_eq!(RejectReason::from_u8(byte).as_u8(), byte);
        assert_eq!(u8::from(StatusClass::from(byte)), byte);
        assert_eq!(u8::from(TargetErrorDetail::try_from(byte)?), byte);
        let detail = InitiatorErrorDetail::try_from(byte);
        assert_eq!(detail.is_ok(), byte <= 0x0b);
        if let Ok(detail) = detail {
            assert_eq!(u8::from(detail), byte);
        }
    }
    Ok(())
}

#[test]
fn rejected_task_management_function_uses_ff() -> anyhow::Result<()> {
    let rejected = TaskManagementResponseCode::FunctionRejected;
    assert_eq!(rejected as u8, 0xff);
    assert_eq!(TaskManagementResponseCode::try_from(0xff)?, rejected);
    assert!(TaskManagementResponseCode::try_from(7).is_err());
    Ok(())
}

#[test]
fn sense_format_and_key_flags_are_independent() -> anyhow::Result<()> {
    use iscsi_client_rs::models::data::sense_data::{FIXED_MIN_LEN, SenseData};
    let mut buf = [0; FIXED_MIN_LEN + 2];
    buf[1] = FIXED_MIN_LEN as u8;
    buf[2] = 0xf1;
    buf[4] = 0xe6;
    let sense = SenseData::parse(&buf)?;
    assert!(sense.valid && sense.filemark && sense.eom && sense.ili);
    assert_eq!(sense.response_code, 0x71);
    assert_eq!(sense.sense_key, 6);
    for code in [0x72, 0x73, 0x74] {
        buf[2] = code;
        assert!(SenseData::parse(&buf[2..]).is_err());
    }
    Ok(())
}

#[test]
fn opcode_updates_preserve_immediate_and_reserved_bits() -> anyhow::Result<()> {
    use iscsi_client_rs::models::opcode::{BhsOpcode, Opcode, RawBhsOpcode};

    for byte in u8::MIN..=u8::MAX {
        let mut raw = RawBhsOpcode::from_raw(byte);
        assert_eq!(raw.i(), byte & 0x40 != 0);
        assert_eq!(raw.opcode_raw(), byte & 0x3f);
        raw.set_opcode_known(Opcode::Reject);
        assert_eq!(raw.raw(), (byte & 0xc0) | 0x3f);
        let decoded = BhsOpcode::try_from(raw.raw())?;
        assert_eq!(decoded.opcode, Opcode::Reject);
        assert_eq!(u8::from(&decoded), (byte & 0x40) | 0x3f);
        raw.set_i();
        raw.set_opcode_raw(0xc1);
        assert_eq!(raw.raw(), (byte & 0x80) | 0x41);
    }
    Ok(())
}
