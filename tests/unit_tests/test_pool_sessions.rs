// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use iscsi_client_rs::{
    cfg::config::{Config, login_keys_operational},
    client::{client::ClientConnection, pool_sessions::Pool},
    models::{
        common::HEADER_LEN,
        identifiers::{Cid, Isid, Tsih},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

async fn accept_login(
    listener: &TcpListener,
    negotiation: &[u8],
    tsih: Tsih,
) -> Result<TcpStream> {
    let (mut peer, _) = listener.accept().await?;
    let mut request = [0; HEADER_LEN];
    peer.read_exact(&mut request).await?;
    let data_len = u32::from_be_bytes([0, request[5], request[6], request[7]]) as usize;
    let mut payload = vec![0; (data_len + 3) & !3];
    peer.read_exact(&mut payload).await?;

    let mut response = [0; HEADER_LEN];
    response[0] = 0x23; // Login Response
    response[1] = 0x87; // Transit from Operational to Full Feature
    let length = (negotiation.len() as u32).to_be_bytes();
    response[5..8].copy_from_slice(&length[1..]);
    response[8..14].copy_from_slice(&request[8..14]);
    response[14..16].copy_from_slice(&tsih.get().to_be_bytes());
    response[16..20].copy_from_slice(&request[16..20]);
    response[24..28].copy_from_slice(&10u32.to_be_bytes());
    response[28..32].copy_from_slice(&1u32.to_be_bytes());
    response[32..36].copy_from_slice(&128u32.to_be_bytes());
    let mut data = negotiation.to_vec();
    data.resize((data.len() + 3) & !3, 0);
    peer.write_all(&response).await?;
    peer.write_all(&data).await?;
    Ok(peer)
}

#[tokio::test]
async fn duplicate_cid_preserves_existing_connection() -> Result<()> {
    check_rejected_connection(Tsih::new(1), Cid::ZERO, "CID=0 already exists").await
}

#[tokio::test]
async fn unexpected_tsih_does_not_create_another_session() -> Result<()> {
    check_rejected_connection(
        Tsih::new(2),
        Cid::from(1),
        "expected TSIH=1, received TSIH=2",
    )
    .await
}

async fn check_rejected_connection(
    second_tsih: Tsih,
    cid: Cid,
    expected_error: &str,
) -> Result<()> {
    let mut cfg = Config::load_from_file("tests/config.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    let negotiation = login_keys_operational(&cfg);
    let stop = CancellationToken::new();
    let server_stop = stop.clone();
    let tsih = Tsih::new(1);

    let server = tokio::spawn(async move {
        let mut peers = Vec::new();
        for tsih in [tsih, second_tsih] {
            let peer = accept_login(&listener, &negotiation, tsih).await?;
            peers.push(peer);
        }
        server_stop.cancelled().await;
        Ok::<_, anyhow::Error>(())
    });

    let pool = Pool::new(&cfg);
    let original = ClientConnection::connect(cfg.clone(), stop.child_token()).await?;
    let logged_in = pool
        .login_and_insert(
            Arc::from(cfg.login.identity.target_name.as_str()),
            Isid::new([0, 1, 2, 3, 4, 5]),
            Cid::ZERO,
            original.clone(),
        )
        .await?;
    assert_eq!(logged_in, tsih);
    let session = pool.session(tsih)?;
    let before = session
        .conns
        .get(&Cid::ZERO)
        .context("missing CID")?
        .value()
        .clone();

    let second = ClientConnection::connect(cfg, stop.child_token()).await?;
    let result = pool.add_connection_to_session(tsih, cid, second).await;
    let error = result.expect_err("invalid connection must be rejected");
    assert!(error.to_string().contains(expected_error), "{error:#}");

    let after = session
        .conns
        .get(&Cid::ZERO)
        .context("original CID removed")?;
    assert!(Arc::ptr_eq(&before, after.value()));
    assert!(Arc::ptr_eq(&after.value().conn, &original));
    assert_eq!(session.conns.len(), 1);
    assert_eq!(pool.sessions.len(), 1);

    stop.cancel();
    server.await??;
    Ok(())
}

#[tokio::test]
async fn unsolicited_nop_is_answered_by_the_owning_session() -> Result<()> {
    let mut cfg = Config::load_from_file("tests/config.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    let negotiation = login_keys_operational(&cfg);
    let (ready, bound) = tokio::sync::oneshot::channel::<()>();
    let tsih = Tsih::new(1);
    let server = tokio::spawn(async move {
        let mut peer = accept_login(&listener, &negotiation, tsih).await?;
        bound.await?;
        let mut nop = [0; HEADER_LEN];
        nop[0] = 0x20; // NOP-In
        nop[1] = 0x80;
        nop[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        nop[20..24].copy_from_slice(&7u32.to_be_bytes());
        nop[24..28].copy_from_slice(&11u32.to_be_bytes());
        nop[28..32].copy_from_slice(&1u32.to_be_bytes());
        nop[32..36].copy_from_slice(&128u32.to_be_bytes());
        peer.write_all(&nop).await?;

        let mut reply = [0; HEADER_LEN];
        timeout(Duration::from_secs(2), peer.read_exact(&mut reply)).await??;
        assert_eq!(reply[0], 0x40, "expected immediate NOP-Out");
        assert_eq!(&reply[16..20], &u32::MAX.to_be_bytes());
        assert_eq!(&reply[20..24], &7u32.to_be_bytes());
        Ok::<_, anyhow::Error>(())
    });
    let pool = Pool::new(&cfg);
    let conn =
        ClientConnection::connect(cfg.clone(), pool.cancel_token().child_token()).await?;
    pool.login_and_insert(
        Arc::from(cfg.login.identity.target_name.as_str()),
        Isid::new([0, 1, 2, 3, 4, 5]),
        Cid::ZERO,
        conn,
    )
    .await?;
    ready.send(()).expect("mock target exited before binding");
    server.await??;
    Ok(())
}

#[tokio::test]
async fn graceful_shutdown_sends_logout_after_quiescing_requests() -> Result<()> {
    let mut cfg = Config::load_from_file("tests/config.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    let negotiation = login_keys_operational(&cfg);
    let server = tokio::spawn(async move {
        let mut peer = accept_login(&listener, &negotiation, Tsih::new(1)).await?;
        let mut request = [0; HEADER_LEN];
        peer.read_exact(&mut request)
            .await
            .context("missing Logout before FIN")?;
        assert_eq!(request[0] & 0x3f, 0x06);
        assert_eq!(request[1] & 0x7f, 0, "expected CloseSession");
        let mut response = [0; HEADER_LEN];
        response[0] = 0x26;
        response[1] = 0x80;
        response[16..20].copy_from_slice(&request[16..20]);
        response[24..28].copy_from_slice(&11u32.to_be_bytes());
        peer.write_all(&response).await?;
        assert_eq!(peer.read(&mut request).await?, 0);
        Ok::<_, anyhow::Error>(())
    });
    let pool = Pool::new(&cfg);
    let conn = ClientConnection::connect(cfg.clone(), CancellationToken::new()).await?;
    pool.login_and_insert(
        Arc::from(cfg.login.identity.target_name.as_str()),
        Isid::new([0, 1, 2, 3, 4, 5]),
        Cid::ZERO,
        conn.clone(),
    )
    .await?;
    timeout(
        Duration::from_secs(2),
        pool.shutdown_gracefully(Duration::from_secs(1)),
    )
    .await??;
    timeout(Duration::from_secs(2), server).await???;
    conn.kill_now();
    Ok(())
}

#[tokio::test]
async fn abort_task_closes_only_the_referenced_command_on_success() -> Result<()> {
    use iscsi_client_rs::{
        models::{
            identifiers::{Itt, Lun},
            task_management::response::TaskManagementResponseCode,
        },
        state_machine::tur_states::TurCtx,
    };
    let mut cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    let negotiation = login_keys_operational(&cfg);
    let tsih = Tsih::new(1);
    let pool = Pool::new(&cfg);
    let cid = Cid::ZERO;
    let conn =
        ClientConnection::connect(cfg.clone(), pool.cancel_token().child_token()).await?;
    let login = pool.login_and_insert(
        Arc::from(cfg.login.identity.target_name.as_str()),
        Isid::new([0, 1, 2, 3, 4, 5]),
        cid,
        conn.clone(),
    );
    let (_, mut peer) =
        tokio::try_join!(login, accept_login(&listener, &negotiation, tsih))?;
    let session = pool.session(tsih)?;
    let lun = Lun::new(1 << 48);
    assert!(session.abort_task(cid, 42.into()).await.is_err());

    let command = session.execute_with_ctx(cid, |env| TurCtx::from_execute_env(env, lun));
    let abort = async {
        let mut original = [0; HEADER_LEN];
        peer.read_exact(&mut original).await?;
        let itt = Itt::new(u32::from_be_bytes(original[16..20].try_into()?))?;
        assert!(session.abort_task(1.into(), itt).await.is_err());
        for (sn, code, expected) in [
            (11u32, 255, TaskManagementResponseCode::FunctionRejected),
            (12, 0, TaskManagementResponseCode::FunctionComplete),
        ] {
            let target = async {
                let mut req = [0; HEADER_LEN];
                peer.read_exact(&mut req).await?;
                assert_eq!(&req[..2], &[0x42, 0x81]);
                assert_eq!(&req[8..16], &lun.get().to_be_bytes());
                assert_ne!(&req[16..20], &original[16..20]);
                assert_eq!(&req[20..24], &original[16..20]);
                assert_eq!(&req[24..28], &2u32.to_be_bytes());
                assert_eq!(&req[28..32], &sn.to_be_bytes());
                assert_eq!(&req[32..36], &original[24..28]);
                let mut rsp = [0; HEADER_LEN];
                rsp[..3].copy_from_slice(&[0x22, 0x80, code]);
                rsp[16..20].copy_from_slice(&req[16..20]);
                rsp[24..28].copy_from_slice(&sn.to_be_bytes());
                peer.write_all(&rsp).await?;
                Ok::<_, anyhow::Error>(())
            };
            let (response, ()) = tokio::try_join!(session.abort_task(cid, itt), target)?;
            assert_eq!(response, expected);
        }
        Ok::<_, anyhow::Error>(())
    };
    let (result, aborted) = timeout(Duration::from_secs(3), async {
        tokio::join!(command, abort)
    })
    .await?;
    aborted?;
    assert!(
        result
            .expect_err("task still completed")
            .is::<iscsi_client_rs::client::TaskAborted>()
    );
    assert!(!conn.is_poisoned());
    conn.graceful_quiesce(Duration::ZERO).await?;
    Ok(())
}

#[tokio::test]
async fn reset_only_concludes_matching_lun_across_connections_on_success() -> Result<()> {
    use iscsi_client_rs::{
        client::TaskAborted,
        models::{
            identifiers::Lun, task_management::response::TaskManagementResponseCode,
        },
        state_machine::tur_states::TurCtx,
    };
    let mut cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    cfg.login.limits.max_connections = 2;
    let negotiation = login_keys_operational(&cfg);
    let tsih = Tsih::new(1);
    let pool = Pool::new(&cfg);
    let connect =
        || ClientConnection::connect(cfg.clone(), pool.cancel_token().child_token());
    let first = Cid::ZERO;
    let second = Cid::from(1);
    let login = pool.login_and_insert(
        Arc::from(cfg.login.identity.target_name.as_str()),
        Isid::new([0, 1, 2, 3, 4, 5]),
        first,
        connect().await?,
    );
    let (_, mut a) =
        tokio::try_join!(login, accept_login(&listener, &negotiation, tsih))?;
    let attach = pool.add_connection_to_session(tsih, second, connect().await?);
    let (_, mut b) =
        tokio::try_join!(attach, accept_login(&listener, &negotiation, tsih))?;
    let session = pool.session(tsih)?;
    let lun = Lun::new(1 << 48);
    let tur = |cid, unit| {
        session.execute_with_ctx(cid, move |env| TurCtx::from_execute_env(env, unit))
    };
    let mut first_task = std::pin::pin!(tur(first, lun));
    let mut second_task = std::pin::pin!(tur(second, lun));
    let target = async {
        let mut original = [0; HEADER_LEN];
        let mut other = [0; HEADER_LEN];
        b.read_exact(&mut other).await?;
        assert_eq!(&other[8..16], &[0; 8]);
        tokio::select! {
            result = &mut first_task => panic!("early completion {result:?}"),
            result = a.read_exact(&mut original) => { result?; },
        }
        tokio::select! {
            result = &mut second_task => panic!("early completion {result:?}"),
            result = b.read_exact(&mut original) => { result?; },
        }
        for (sn, code, expected) in [
            (11u32, 255, TaskManagementResponseCode::FunctionRejected),
            (12, 0, TaskManagementResponseCode::FunctionComplete),
        ] {
            let reply = async {
                let mut req = [0; HEADER_LEN];
                a.read_exact(&mut req).await?;
                assert_eq!(&req[..2], &[0x42, 0x85]);
                assert_eq!(&req[8..16], &lun.get().to_be_bytes());
                assert_eq!(&req[20..24], &[255; 4]);
                assert_eq!(&req[24..28], &4u32.to_be_bytes());
                assert_eq!(&req[28..32], &sn.to_be_bytes());
                assert_eq!(&req[32..40], &[0; 8]);
                let mut rsp = [0; HEADER_LEN];
                rsp[..3].copy_from_slice(&[0x22, 0x80, code]);
                rsp[16..20].copy_from_slice(&req[16..20]);
                rsp[24..28].copy_from_slice(&sn.to_be_bytes());
                a.write_all(&rsp).await?;
                Ok::<_, anyhow::Error>(())
            };
            let (response, ()) =
                tokio::try_join!(session.logical_unit_reset(first, lun), reply)?;
            assert_eq!(response, expected);
            if code != 0 {
                assert!(timeout(Duration::ZERO, &mut first_task).await.is_err());
                assert!(timeout(Duration::ZERO, &mut second_task).await.is_err());
            }
        }
        let mut rsp = [0; HEADER_LEN];
        rsp[..2].copy_from_slice(&[0x21, 0x80]);
        rsp[16..20].copy_from_slice(&other[16..20]);
        rsp[24..28].copy_from_slice(&11u32.to_be_bytes());
        b.write_all(&rsp).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (other, reset) = timeout(Duration::from_secs(3), async {
        tokio::join!(tur(second, Lun::ZERO), target)
    })
    .await?;
    reset?;
    let (one, two) = timeout(Duration::from_secs(1), async {
        tokio::join!(first_task, second_task)
    })
    .await?;
    for result in [one, two] {
        assert!(
            result
                .expect_err("task still completed")
                .is::<TaskAborted>()
        );
    }
    other?;
    pool.cancel_token().cancel();
    Ok(())
}

#[tokio::test]
async fn erl1_requires_explicit_target_confirmation() -> Result<()> {
    for reply in [
        "",
        "ErrorRecoveryLevel=0\0",
        "ErrorRecoveryLevel=1\0",
        "ErrorRecoveryLevel=1\0ErrorRecoveryLevel=0\0",
    ] {
        let mut cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        cfg.login.transport.target_address = listener.local_addr()?.to_string();
        cfg.login.recovery.error_recovery_level = 1;
        let pool = Pool::new(&cfg);
        let conn =
            ClientConnection::connect(cfg.clone(), pool.cancel_token().child_token())
                .await?;
        let negotiation = format!("HeaderDigest=None\0{reply}");
        let login = pool.login_and_insert(
            Arc::from(cfg.login.identity.target_name.as_str()),
            Isid::new([0, 1, 2, 3, 4, 5]),
            Cid::ZERO,
            conn,
        );
        let (result, peer) = tokio::join!(
            login,
            accept_login(&listener, negotiation.as_bytes(), Tsih::new(1))
        );
        let _peer = peer?;
        let accepted = reply == "ErrorRecoveryLevel=1\0";
        assert_eq!(result.is_ok(), accepted, "{result:?}");
        assert_eq!(pool.sessions.len(), usize::from(accepted));
        pool.cancel_token().cancel();
    }
    Ok(())
}

#[tokio::test]
async fn erl1_second_connection_inherits_session_negotiation() -> Result<()> {
    let mut cfg = Config::load_from_file("tests/configs/tgt/plain.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    cfg.login.recovery.error_recovery_level = 1;
    cfg.login.limits.max_connections = 2;
    let pool = Pool::new(&cfg);
    let connect =
        || ClientConnection::connect(cfg.clone(), pool.cancel_token().child_token());
    let login = pool.login_and_insert(
        Arc::from(cfg.login.identity.target_name.as_str()),
        Isid::new([0, 1, 2, 3, 4, 5]),
        Cid::ZERO,
        connect().await?,
    );
    let (tsih, _first) = tokio::try_join!(
        login,
        accept_login(&listener, b"ErrorRecoveryLevel=1\0", Tsih::new(1))
    )?;
    let attach = pool.add_connection_to_session(tsih, Cid::new(1), connect().await?);
    let (_, _second) = tokio::try_join!(
        attach,
        accept_login(&listener, b"HeaderDigest=None\0", tsih)
    )?;
    assert_eq!(
        pool.sessions
            .get(&tsih)
            .context("missing ERL1 session")?
            .value()
            .conns
            .len(),
        2
    );
    pool.cancel_token().cancel();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_logins_publish_one_connection_for_the_same_cid() -> Result<()> {
    let mut cfg = Config::load_from_file("tests/config.yaml")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.login.transport.target_address = listener.local_addr()?.to_string();
    let negotiation = login_keys_operational(&cfg);
    let pool = Pool::new(&cfg);
    let tsih = Tsih::new(1);
    let connect =
        || ClientConnection::connect(cfg.clone(), pool.cancel_token().child_token());
    let first = connect().await?;
    let second = connect().await?;
    let login = |conn| {
        let pool = pool.clone();
        let target = Arc::from(cfg.login.identity.target_name.as_str());
        tokio::spawn(async move {
            pool.login_and_insert(target, Isid::new([0, 1, 2, 3, 4, 5]), Cid::ZERO, conn)
                .await
        })
    };
    let a = login(first.clone());
    let b = login(second.clone());
    let _peers = tokio::try_join!(
        accept_login(&listener, &negotiation, tsih),
        accept_login(&listener, &negotiation, tsih),
    )?;
    let (a, b) = tokio::try_join!(a, b)?;
    let (winner, loser, err) = match (a, b) {
        (Ok(id), Err(e)) if id == tsih => (first, second, e),
        (Err(e), Ok(id)) if id == tsih => (second, first, e),
        other => anyhow::bail!("expected exactly one successful login, got {other:?}"),
    };
    assert!(err.to_string().contains("CID=0 already exists"));
    let session = pool.session(tsih)?;
    assert_eq!(pool.sessions.len(), 1);
    assert_eq!(session.conns.len(), 1);
    let active = session.conns.get(&Cid::ZERO).context("missing winner")?;
    assert!(Arc::ptr_eq(&active.value().conn, &winner));
    let err = timeout(Duration::from_secs(1), loser.send_keepalive(0.into()))
        .await?
        .expect_err("loser must not be bound");
    assert!(err.to_string().contains("not bound"), "{err:#}");
    Ok(())
}
