// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::time::Duration;

use anyhow::Result;
use thiserror::Error;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;


#[derive(Debug, Error)]
pub(crate) enum ClientIoError {
    #[error("{label} cancelled")]
    Cancelled { label: &'static str },
    #[error("{label} timeout")]
    Timeout { label: &'static str },
}

pub(in crate::client) fn is_timeout_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ClientIoError>()
        .is_some_and(|client_error| matches!(client_error, ClientIoError::Timeout { .. }))
}

pub(super) async fn io_with_timeout<F, T>(
    label: &'static str,
    fut: F,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<T>
where
    F: Future<Output = std::io::Result<T>>,
{
    #[cfg(feature = "profiling-puffin")]
    profiling::scope!("io_with_timeout", label);
    tokio::select! {
        _ = cancel.cancelled() => Err(ClientIoError::Cancelled { label }.into()),
        res = timeout(io_timeout, fut) => {
            match res {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(e)) => Err(e.into()),
                Err(_) => Err(ClientIoError::Timeout { label }.into()),
            }
        }
    }
}
