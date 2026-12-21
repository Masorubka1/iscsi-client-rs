// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use iscsi_client_rs::models::{
    common::HEADER_LEN,
    identifiers::{Itt, Ttt},
    parse::Pdu,
    snack::SnackRequestBuilder,
};

#[test]
fn snack_variants_round_trip_through_pdu_parser() -> anyhow::Result<()> {
    let itt = Itt::new(23)?;
    for (request, flags, task, transfer, first, count) in [
        (
            SnackRequestBuilder::data(itt, 7, 2),
            0x80,
            itt.get(),
            Ttt::NONE,
            7,
            2,
        ),
        (
            SnackRequestBuilder::status(8, 3),
            0x81,
            Itt::RESERVED,
            Ttt::NONE,
            8,
            3,
        ),
        (
            SnackRequestBuilder::data_ack(1.into(), 42.into(), 9),
            0x82,
            Itt::RESERVED,
            42,
            9,
            0,
        ),
        (
            SnackRequestBuilder::r_data(itt, 5)?,
            0x83,
            itt.get(),
            5,
            0,
            0,
        ),
    ] {
        let mut bytes = [0; HEADER_LEN];
        request
            .exp_stat_sn(10.into())
            .header
            .to_bhs_bytes(&mut bytes)?;
        assert_eq!(&bytes[..2], &[0x10, flags]);
        let Pdu::SnackRequest(parsed) = Pdu::from_bhs_bytes(&mut bytes)? else {
            anyhow::bail!("expected SNACK");
        };
        assert_eq!(parsed.initiator_task_tag.get(), task);
        assert_eq!(parsed.target_transfer_tag.get(), transfer);
        assert_eq!(parsed.exp_stat_sn.get(), 10);
        assert_eq!(parsed.beg_run.get(), first);
        assert_eq!(parsed.run_length.get(), count);
    }
    Ok(())
}

#[test]
fn invalid_snack_flags_and_r_data_tags_are_rejected() -> anyhow::Result<()> {
    let mut bytes = [0; HEADER_LEN];
    SnackRequestBuilder::status(1, 2)
        .header
        .to_bhs_bytes(&mut bytes)?;
    for flags in 0..=u8::MAX {
        bytes[1] = flags;
        assert_eq!(
            Pdu::from_bhs_bytes(&mut bytes).is_ok(),
            (0x80..=0x83).contains(&flags)
        );
    }
    for tag in [0, u32::MAX] {
        assert!(SnackRequestBuilder::r_data(Itt::default(), tag).is_err());
    }
    Ok(())
}
