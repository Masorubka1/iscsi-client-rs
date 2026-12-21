// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

#[derive(Debug, thiserror::Error)]
#[error("{0} SNACK rejected: Protocol Service CRC error")]
pub(crate) struct SnackRejected(pub(crate) &'static str);
