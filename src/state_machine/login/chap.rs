// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! CHAP text keys and target authentication (RFC 7143 §12.1.3).

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ctutils::CtEq;
use md5::{Digest, Md5};

use crate::cfg::config::{AuthConfig, login_keys_chap_response};

pub(super) fn field<'a>(data: &'a [u8], key: &str) -> Result<&'a str> {
    let mut values = std::str::from_utf8(data)?
        .split('\0')
        .filter_map(|pair| pair.split_once('='))
        .filter_map(|(name, value)| (name == key).then_some(value));
    let value = values.next().with_context(|| format!("missing {key}"))?;
    ensure!(values.next().is_none(), "duplicate {key}");
    Ok(value)
}

fn binary(value: &str) -> Result<Vec<u8>> {
    let bytes = match value.as_bytes() {
        [b'0', b'x' | b'X', data @ ..] => hex::decode(data)?,
        [b'0', b'b' | b'B', data @ ..] => STANDARD.decode(data)?,
        _ => bail!("invalid CHAP binary prefix"),
    };
    ensure!(
        (1..=1024).contains(&bytes.len()),
        "invalid CHAP binary length"
    );
    Ok(bytes)
}

fn digest(id: u8, secret: &str, challenge: &[u8]) -> [u8; 16] {
    Md5::new()
        .chain_update([id])
        .chain_update(secret.as_bytes())
        .chain_update(challenge)
        .finalize()
        .into()
}

pub(super) struct TargetProof {
    username: String,
    expected: [u8; 16],
}

impl TargetProof {
    pub(super) fn verify(self, data: &[u8]) -> Result<()> {
        let name = field(data, "CHAP_N")?;
        let response = binary(field(data, "CHAP_R")?)?;
        ensure!(
            name == self.username
                && bool::from(self.expected.as_slice().ct_eq(&response)),
            "mutual CHAP target authentication failed"
        );
        Ok(())
    }
}

pub(super) fn answer(
    auth: &AuthConfig,
    data: &[u8],
) -> Result<(Vec<u8>, Option<TargetProof>)> {
    let (initiator, target) = match auth {
        AuthConfig::Chap(credentials) => (credentials, None),
        AuthConfig::MutualChap { initiator, target } => (initiator, Some(target)),
        AuthConfig::None => bail!("missing CHAP credentials"),
    };
    ensure!(field(data, "CHAP_A")? == "5", "unsupported CHAP algorithm");
    let id = field(data, "CHAP_I")?.parse::<u8>()?;
    let challenge = binary(field(data, "CHAP_C")?)?;
    let response = digest(id, &initiator.secret, &challenge);
    let mut keys = login_keys_chap_response(
        &initiator.username,
        &format!("0x{}", hex::encode_upper(response)),
    );
    let Some(target) = target else {
        return Ok((keys, None));
    };

    let reverse_id = rand::random::<u8>();
    let reverse_challenge = rand::random::<[u8; 32]>();
    ensure!(challenge != reverse_challenge, "reflected CHAP challenge");
    keys.extend_from_slice(
        format!(
            "CHAP_I={reverse_id}\0CHAP_C=0x{}\0",
            hex::encode(reverse_challenge)
        )
        .as_bytes(),
    );
    Ok((
        keys,
        Some(TargetProof {
            username: target.username.clone(),
            expected: digest(reverse_id, &target.secret, &reverse_challenge),
        }),
    ))
}
