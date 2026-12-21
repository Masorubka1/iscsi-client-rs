// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::Result;
use iscsi_client_rs::models::{
    common::HEADER_LEN,
    identifiers::Lun,
    parse::Pdu,
    task_management::request::{TaskManagementFunction, TaskManagementRequestBuilder},
};

#[test]
fn reset_has_no_referenced_task() -> Result<()> {
    let request =
        TaskManagementRequestBuilder::logical_unit_reset(Lun::new(1 << 48), 42.into())
            .cmd_sn(10.into())
            .exp_stat_sn(11.into());
    let mut bytes = [0; HEADER_LEN];
    request.header.to_bhs_bytes(&mut bytes)?;
    assert_eq!(&bytes[..2], &[0x42, 0x85]);
    assert_eq!(&bytes[20..24], &[0xff; 4]);
    assert_eq!(&bytes[32..], &[0; 16]);
    let Pdu::TaskManagementRequest(header) = Pdu::from_bhs_bytes(&mut bytes)? else {
        anyhow::bail!("wrong PDU type");
    };
    assert_eq!(header.function()?, TaskManagementFunction::LogicalUnitReset);
    Ok(())
}

#[test]
fn malformed_task_management_headers_are_rejected() {
    assert!(Pdu::from_bhs_bytes(&mut []).is_err());
    for (opcode, flags) in [(0x42, 0x81), (0x22, 0x80)] {
        let mut valid = [0; HEADER_LEN];
        valid[..2].copy_from_slice(&[opcode, flags]);
        assert!(Pdu::from_bhs_bytes(&mut valid).is_ok());
        for index in [1, 4, 7] {
            let mut bad = valid;
            bad[index] ^= if index == 1 { 0x80 } else { 1 };
            assert!(Pdu::from_bhs_bytes(&mut bad).is_err());
        }
    }
}

#[test]
fn final_bit_does_not_change_task_function() -> Result<()> {
    use iscsi_client_rs::models::{
        common::SendingData, task_management::request::TaskManagementRequest,
    };

    let mut request = TaskManagementRequest::default();
    for function in [
        TaskManagementFunction::AbortTask,
        TaskManagementFunction::LogicalUnitReset,
    ] {
        request.function = function as u8;
        assert!(!request.get_final_bit());
        assert_eq!(request.function()?, function);
        request.set_final_bit();
        request.set_final_bit();
        assert!(request.get_final_bit());
        assert_eq!(request.function()?, function);
    }
    Ok(())
}
