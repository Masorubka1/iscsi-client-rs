// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use iscsi_client_rs::{
    cfg::config::Config,
    client::client::ClientConnection,
    models::identifiers::{Isid, Lun},
};
use tokio_util::sync::CancellationToken;

pub fn init_test_logger() {
    #[cfg(feature = "logger")]
    let _ = iscsi_client_rs::cfg::logger::init_logger(&test_path());
}

pub fn test_path() -> String {
    std::env::var("TEST_CONFIG").unwrap_or_else(|_| "tests/config.yaml".into())
}

pub fn load_config() -> Result<Config> {
    let path = test_path();
    let pb = PathBuf::from(path);
    let cfg = Config::load_from_file(&pb)
        .with_context(|| format!("failed to load {:?}", pb))?;
    Ok(cfg)
}

pub async fn connect_cfg(cfg: &Config) -> Result<Arc<ClientConnection>> {
    ClientConnection::connect(cfg.clone(), CancellationToken::new()).await
}

pub fn test_isid() -> Isid {
    Isid::new([0, 2, 61, 0, 0, 14])
}

pub fn get_lun() -> Lun {
    if test_path().contains("/truenas/") {
        0.into()
    } else {
        (1u64 << 48).into()
    }
}
