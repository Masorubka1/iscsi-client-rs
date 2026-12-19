// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::collections::HashMap;

use anyhow::{Context, Result, anyhow};
use tracing::warn;

pub(super) fn parse_login_text_map(data: &[u8]) -> Result<HashMap<String, Vec<String>>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for entry in data.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let entry_str = std::str::from_utf8(entry)
            .context("login response contains invalid UTF-8 text")?;
        let (key, value) = entry_str.split_once('=').ok_or_else(|| {
            anyhow!("login response entry '{entry_str}' is missing '=' separator")
        })?;
        let value = value.trim().to_string();
        if value == "NotUnderstood" {
            warn!("{}={}", key.to_string(), value);
            continue;
        }

        map.entry(key.to_string())
            .or_default()
            .push(value.trim().to_string());
    }
    Ok(map)
}
