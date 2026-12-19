// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::fs;

use anyhow::{Context, Result};
use bytes::Bytes;
use hex::FromHex;
use iscsi_client_rs::{
    cfg::{cli::resolve_config_path, config::Config},
    control_block::write::build_write10,
    models::{
        command::{
            common::{ResponseCode, TaskAttribute},
            request::{ScsiCommandRequest, ScsiCommandRequestBuilder},
            response::ScsiCommandResponse,
        },
        common::{Builder, HEADER_LEN},
        data_fromat::{PDUWithData, PduRequest},
    },
};

fn load_fixture(path: &str) -> Result<Vec<u8>> {
    let s = fs::read_to_string(path)?;
    let cleaned = s.trim().replace(|c: char| c.is_whitespace(), "");
    Ok(Vec::from_hex(&cleaned)?)
}

#[test]
fn test_write_pdu_build() -> Result<()> {
    let cfg = resolve_config_path("tests/config.yaml")
        .and_then(Config::load_from_file)
        .context("failed to resolve or load config")?;

    let expected =
        load_fixture("tests/unit_tests/fixtures/scsi_commands/write10_request.hex")?;

    let lun_bytes = [0, 1, 0, 0, 0, 0, 0, 0];
    let lun_be = u64::from_be_bytes(lun_bytes);
    let itt = 2_u32;
    let cmd_sn = 0;
    let exp_stat_sn = 2;

    let mut cdb = [0u8; 16];
    build_write10(&mut cdb, 0x1234, 0, 0, 1);

    let write_buf = vec![0x01; 512];

    let header_builder = ScsiCommandRequestBuilder::new()
        .lun(lun_be)
        .initiator_task_tag(itt)
        .cmd_sn(cmd_sn)
        .exp_stat_sn(exp_stat_sn)
        .expected_data_transfer_length(write_buf.len() as u32)
        .scsi_descriptor_block(&cdb)
        .write()
        .task_attribute(TaskAttribute::Simple);

    let mut header_buf = [0u8; HEADER_LEN];
    header_builder.header.to_bhs_bytes(&mut header_buf)?;

    let mut builder = PduRequest::<ScsiCommandRequest>::new_request(header_buf, &cfg);
    builder.append_data(write_buf.as_slice())?;

    let (hdr_bytes, body_bytes) =
        &builder.build(cfg.login.flow.max_recv_data_segment_length as usize)?;

    assert_eq!(&hdr_bytes[..], &expected[..HEADER_LEN], "BHS mismatch");
    assert_eq!(
        body_bytes,
        &expected[HEADER_LEN..],
        "Data-Out payload mismatch"
    );

    Ok(())
}

#[test]
fn test_write_response_parse() -> Result<()> {
    let cfg = resolve_config_path("tests/config.yaml")
        .and_then(Config::load_from_file)
        .context("failed to resolve or load config")?;

    let bytes =
        load_fixture("tests/unit_tests/fixtures/scsi_commands/write10_response.hex")?;
    assert!(bytes.len() >= HEADER_LEN);

    let mut hdr_buf = [0u8; HEADER_LEN];
    hdr_buf.copy_from_slice(&bytes[..HEADER_LEN]);

    let mut pdu = PDUWithData::<ScsiCommandResponse>::from_header_slice(hdr_buf, &cfg);
    pdu.parse_with_buff(&Bytes::copy_from_slice(&bytes[HEADER_LEN..]))?;

    assert!(pdu.data()?.is_empty());
    assert!(pdu.header_digest.is_none());
    assert!(pdu.data_digest.is_none());

    let header = pdu.header_view()?;

    assert_eq!(header.stat_sn.get(), 1_914_934_025, "Unexpected StatSN");
    assert_eq!(header.exp_cmd_sn.get(), 104, "Unexpected ExpCmdSN");
    assert_eq!(header.exp_data_sn.get(), 0, "Unexpected ExpDataSN");

    assert_eq!(
        header.response.decode()?,
        ResponseCode::CommandCompleted,
        "Expected GOOD status"
    );

    Ok(())
}

#[tokio::test]
async fn write_spans_unsolicited_data_and_two_r2t_windows() -> Result<()> {
    use std::{
        sync::{Arc, atomic::AtomicU32},
        time::Duration,
    };

    use iscsi_client_rs::{
        cfg::enums::YesNo,
        client::client::ClientConnection,
        models::identifiers::{IttGen, Lun},
        state_machine::{common::StateMachineCtx, write_states::WriteCtx},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };
    use tokio_util::sync::CancellationToken;

    let mut cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    cfg.login.flow.max_recv_data_segment_length = 512;
    cfg.login.flow.first_burst_length = 1536;
    cfg.login.write_flow.initial_r2t = YesNo::No;
    cfg.login.write_flow.immediate_data = YesNo::Yes;
    let cancel = CancellationToken::new();
    let conn = ClientConnection::connect(cfg, cancel.clone()).await?;
    let (mut peer, _) = listener.accept().await?;
    let mut cdb = [0; 16];
    build_write10(&mut cdb, 0, 6, 0, 0);
    let payload: Vec<u8> = (0..6).flat_map(|i| [i; 512]).collect();
    let mut ctx = WriteCtx::new(
        conn.clone(),
        Lun::ZERO,
        &IttGen::default(),
        Arc::new(AtomicU32::new(1)),
        Arc::new(AtomicU32::new(0)),
        cdb,
        payload,
    );

    let target = async {
        let mut header = [0; HEADER_LEN];
        let mut data = [0; 512];
        peer.read_exact(&mut header).await?;
        assert_eq!(header[0] & 0x3f, 1);
        assert_eq!(&header[5..8], &[0, 2, 0]);
        assert_eq!(header[1] & 0x80, 0, "unsolicited Data-Out follows");
        let itt = header[16..20].to_vec();
        peer.read_exact(&mut data).await?;
        assert_eq!(data, [0; 512]);

        // Each tuple describes one sequence: first block, count, transfer tag.
        for (start, count, tag) in [(1u32, 2u32, u32::MAX), (3, 2, 7), (5, 1, 8)] {
            if tag != u32::MAX {
                let mut r2t = [0; HEADER_LEN];
                r2t[0] = 0x31;
                r2t[1] = 0x80;
                r2t[16..20].copy_from_slice(&itt);
                r2t[20..24].copy_from_slice(&tag.to_be_bytes());
                r2t[36..40].copy_from_slice(&(tag - 7).to_be_bytes());
                r2t[40..44].copy_from_slice(&(start * 512).to_be_bytes());
                r2t[44..48].copy_from_slice(&(count * 512).to_be_bytes());
                peer.write_all(&r2t).await?;
            }
            for sn in 0..count {
                peer.read_exact(&mut header).await?;
                assert_eq!(header[0] & 0x3f, 5);
                assert_eq!(header[1] & 0x80 != 0, sn + 1 == count);
                assert_eq!(&header[5..8], &[0, 2, 0]);
                assert_eq!(&header[16..20], itt);
                assert_eq!(&header[20..24], &tag.to_be_bytes());
                assert_eq!(&header[36..40], &sn.to_be_bytes());
                assert_eq!(&header[40..44], &((start + sn) * 512).to_be_bytes());
                peer.read_exact(&mut data).await?;
                assert_eq!(data, [(start + sn) as u8; 512]);
            }
        }
        let mut status = [0; HEADER_LEN];
        status[0] = 0x21;
        status[1] = 0x80;
        status[16..20].copy_from_slice(&itt);
        peer.write_all(&status).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (outcome, ()) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(ctx.execute(&cancel), target)
    })
    .await??;
    assert_eq!(outcome.sent_bytes, 3072);
    assert!(!conn.is_poisoned());
    cancel.cancel();
    Ok(())
}
