// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use iscsi_client_rs::{
    cfg::config::Config, client::pool_sessions::Pool, state_machine::tur_states::TurCtx,
};

use crate::integration_tests::common::{connect_cfg, get_lun, load_config, test_isid};

#[tokio::test]
async fn login_and_tur() -> Result<()> {
    super::common::init_test_logger();

    let cfg: Config = load_config()?;
    let conn = connect_cfg(&cfg).await?;

    // ---- Pool ----
    let pool = Pool::new(&cfg);

    // ---- Login via Pool ----
    let isid = test_isid();
    let cid = 1u16.into();
    let target_name: Arc<str> = Arc::from(cfg.login.identity.target_name.clone());

    let tsih = pool
        .login_and_insert(target_name, isid, cid, conn.clone())
        .await
        .context("pool login failed")?;

    let lun = get_lun();

    // ---- TEST UNIT READY via Pool ----
    let _ = pool
        .execute_with_ctx(tsih, cid, |env| TurCtx::from_execute_env(env, lun))
        .await;

    pool.execute_with_ctx(tsih, cid, |env| TurCtx::from_execute_env(env, lun))
        .await
        .context("TUR failed")?;

    pool.shutdown_gracefully(Duration::from_secs(10)).await?;

    assert!(
        pool.sessions.get(&tsih).is_none(),
        "session must be removed from pool after CloseSession"
    );

    Ok(())
}

#[tokio::test]
#[ignore = "resets a whole LUN, run only against an isolated test target"]
async fn logical_unit_reset() -> Result<()> {
    use iscsi_client_rs::models::{
        identifiers::Cid, task_management::response::TaskManagementResponseCode,
    };

    let cfg = load_config()?;
    let pool = Pool::new(&cfg);
    let cid = Cid::ZERO;
    let tsih = pool
        .login_and_insert(
            Arc::from(cfg.login.identity.target_name.as_str()),
            test_isid(),
            cid,
            connect_cfg(&cfg).await?,
        )
        .await?;
    let session = pool.session(tsih)?;
    let lun = get_lun();
    assert_eq!(
        session.logical_unit_reset(cid, lun).await?,
        TaskManagementResponseCode::FunctionComplete
    );
    // A reset can queue several Unit Attentions (SAM-5 §5.14); each TUR
    // clears one. The LUN must become ready once they are consumed.
    let tur = |env| TurCtx::from_execute_env(env, lun);
    let mut attempts = 0;
    while let Err(error) = session.execute_with_ctx(cid, tur).await {
        attempts += 1;
        anyhow::ensure!(
            attempts < 8,
            "LUN not ready after {attempts} TURs: {error:#}"
        );
    }
    pool.shutdown_gracefully(Duration::from_secs(10)).await?;
    Ok(())
}
