// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

#![no_main]

use std::sync::LazyLock;

use bytes::Bytes;
use iscsi_client_rs::{
    cfg::config::Config,
    models::{
        common::{BasicHeaderSegment, HEADER_LEN},
        data::{response::ScsiDataIn, sense_data::SenseData},
        data_fromat::PduResponse,
        parse::Pdu,
    },
};

static CONFIG: LazyLock<Config> = LazyLock::new(|| {
    Config::load_from_file(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/configs/tgt/plain.yaml"
    ))
    .expect("test config")
});

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let _ = SenseData::parse(input);
    let mut bhs = input[..input.len().min(HEADER_LEN)].to_vec();
    let Ok(header) = Pdu::from_bhs_bytes(&mut bhs) else {
        return;
    };
    assert!(input.len() >= HEADER_LEN);
    let _ = header.total_length_bytes();
    if matches!(header, Pdu::ScsiDataIn(_)) {
        let mut pdu = PduResponse::<ScsiDataIn>::from_header_slice(
            bhs.try_into().expect("BHS"),
            &CONFIG,
        );
        if pdu
            .parse_with_buff(&Bytes::copy_from_slice(&input[HEADER_LEN..]))
            .is_ok()
        {
            assert!(pdu.data().is_ok());
        }
    }
});
