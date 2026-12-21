//! This module defines the status codes for iSCSI Login Response PDUs.
//! It includes status classes and details for handling login outcomes.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use core::fmt;

use anyhow::{Result, anyhow, bail};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

crate::models::wire::wire_code! {
    /// The status classes as per RFC 3720 §11.11.1
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StatusClass {
        /// target accepted the request
        Success = 0,
        /// initiator must follow TargetAddress
        Redirection = 1,
        /// mistake on initiator side; do not retry
        InitiatorError = 2,
        /// target temporarily cannot fulfil; may retry
        TargetError = 3,
        Unknown(u8),
    }
}

impl From<u8> for StatusClass {
    fn from(b: u8) -> Self {
        Self::known(b).unwrap_or(Self::Unknown(b))
    }
}
impl From<StatusClass> for u8 {
    fn from(class: StatusClass) -> Self {
        class.wire_byte()
    }
}

/// Represents the detailed status of a login response.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum StatusDetail {
    /// The command completed successfully.
    Success(SuccessDetail),
    /// The initiator is being redirected to another target.
    Redirection(RedirectionDetail),
    /// An error occurred on the initiator side.
    InitiatorErr(InitiatorErrorDetail),
    /// An error occurred on the target side.
    TargetErr(TargetErrorDetail),
}

/// The detail for a successful login.
#[repr(u8)]
#[derive(zerocopy::TryFromBytes, Debug, PartialEq, Eq, Clone)]
pub enum SuccessDetail {
    /// The command completed normally.
    CmdCompletedNormally = 0x00,
}

impl TryFrom<u8> for SuccessDetail {
    type Error = anyhow::Error;

    fn try_from(raw: u8) -> Result<Self> {
        <Self as zerocopy::TryFromBytes>::try_read_from_bytes(&[raw])
            .map_err(|_| anyhow::anyhow!("unknown Success detail code: {raw:#04x}"))
    }
}

/// The detail for a login redirection.
#[repr(u8)]
#[derive(zerocopy::TryFromBytes, Debug, PartialEq, Eq, Clone)]
pub enum RedirectionDetail {
    /// The target has been redirected.
    TargetRedirected = 0x01,
}

impl TryFrom<u8> for RedirectionDetail {
    type Error = anyhow::Error;

    fn try_from(raw: u8) -> Result<Self> {
        <Self as zerocopy::TryFromBytes>::try_read_from_bytes(&[raw])
            .map_err(|_| anyhow::anyhow!("unknown Redirection detail code: {raw:#04x}"))
    }
}

crate::models::wire::wire_code! {
    /// Status-Detail for Status-Class = 0x02 (Initiator Error)
    /// (см. IANA iSCSI Parameters: Login Response Status Codes → Status-Detail for
    /// Status-Class=0x02)
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InitiatorErrorDetail {
        /// 0x00 — Initiator error (общая ошибка инициализатора)
        InitiatorError = 0x00,
        /// 0x01 — Authentication failure
        AuthFailed = 0x01,
        /// 0x02 — Authorization failure
        AuthzFailed = 0x02,
        /// 0x03 — Not found (например, указанный параметр отсутствует)
        NotFound = 0x03,
        /// 0x04 — Target removed
        TargetRemoved = 0x04,
        /// 0x05 — Unsupported version
        UnsupportedVersion = 0x05,
        /// 0x06 — Too many connections
        TooManyConnections = 0x06,
        /// 0x07 — Missing parameter
        MissingParameter = 0x07,
        /// 0x08 — Can't include in session
        CantIncludeInSession = 0x08,
        /// 0x09 — Session type not supported
        SessionTypeNotSupported = 0x09,
        /// 0x0a — Session does not exist
        SessionDoesNotExist = 0x0a,
        /// 0x0b — Invalid during login
        InvalidDuringLogin = 0x0b,
        /// 0x0c–0xff — RESERVATED
        Reserved(u8),
    }
}

impl TryFrom<u8> for InitiatorErrorDetail {
    type Error = anyhow::Error;

    fn try_from(byte: u8) -> Result<Self> {
        Self::known(byte)
            .ok_or_else(|| anyhow!("unknown InitiatorErrorDetail: {byte:#04x}"))
    }
}

crate::models::wire::wire_code! {
    /// iSCSI Login Status-Detail codes for Status-Class = TargetError (0x03)
    #[repr(u8)]
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum TargetErrorDetail {
        /// (0x00) Target is busy, please retry later
        TargetBusy = 0x00,
        /// (0x01) Target’s protected area is busy
        TargetProtectedAreaBusy = 0x01,
        /// (0x02) Target cannot currently allocate requested resource
        TargetResourceUnavailable = 0x02,
        /// (0x03) Target encountered an internal error
        TargetInternalError = 0x03,
        /// (0x04–0xFE) Vendor-specific error
        VendorSpecific(u8),
        /// (0xFF) Reserved
        Reserved(u8),
    }
}

impl TryFrom<u8> for TargetErrorDetail {
    type Error = anyhow::Error;

    fn try_from(raw: u8) -> Result<Self, Self::Error> {
        Ok(Self::known(raw).unwrap_or(if raw == u8::MAX {
            Self::Reserved(raw)
        } else {
            Self::VendorSpecific(raw)
        }))
    }
}

impl TryFrom<(StatusClass, u8)> for StatusDetail {
    type Error = anyhow::Error;

    fn try_from((class, raw): (StatusClass, u8)) -> Result<Self> {
        Ok(match class {
            StatusClass::Success => StatusDetail::Success(SuccessDetail::try_from(raw)?),
            StatusClass::Redirection => {
                StatusDetail::Redirection(RedirectionDetail::try_from(raw)?)
            },
            StatusClass::InitiatorError => {
                StatusDetail::InitiatorErr(InitiatorErrorDetail::try_from(raw)?)
            },
            StatusClass::TargetError => {
                StatusDetail::TargetErr(TargetErrorDetail::try_from(raw)?)
            },
            _ => bail!("invalid class"),
        })
    }
}

impl From<InitiatorErrorDetail> for u8 {
    fn from(detail: InitiatorErrorDetail) -> Self {
        detail.wire_byte()
    }
}

impl From<TargetErrorDetail> for u8 {
    fn from(detail: TargetErrorDetail) -> Self {
        detail.wire_byte()
    }
}

impl From<StatusDetail> for u8 {
    fn from(detail: StatusDetail) -> Self {
        match detail {
            StatusDetail::Success(inner) => inner as u8,
            StatusDetail::Redirection(inner) => inner as u8,
            StatusDetail::InitiatorErr(inner) => inner.into(),
            StatusDetail::TargetErr(inner) => inner.into(),
        }
    }
}

/// Wire-safe, zero-copy wrapper for **Status-Class** (1 byte on the wire).
#[repr(transparent)]
#[derive(
    Copy, Clone, PartialEq, Eq, Default, FromBytes, IntoBytes, KnownLayout, Immutable,
)]
pub struct RawStatusClass(u8);

impl RawStatusClass {
    /// Returns the raw 8-bit value of the status class.
    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Creates a new `RawStatusClass` from a raw 8-bit value.
    #[inline]
    pub const fn from_raw(v: u8) -> Self {
        Self(v)
    }

    /// Decodes the raw value into a `StatusClass` enum.
    #[inline]
    pub fn decode(self) -> StatusClass {
        StatusClass::from(self.0)
    }

    /// Encodes a `StatusClass` enum into the raw value.
    #[inline]
    pub fn encode(&mut self, c: StatusClass) {
        self.0 = u8::from(c);
    }

    /// Checks if the status class is a known value.
    #[inline]
    pub const fn is_known(self) -> bool {
        StatusClass::known(self.0).is_some()
    }
}

impl From<RawStatusClass> for StatusClass {
    #[inline]
    fn from(r: RawStatusClass) -> Self {
        r.decode()
    }
}
impl From<StatusClass> for RawStatusClass {
    #[inline]
    fn from(c: StatusClass) -> Self {
        Self(u8::from(c))
    }
}

impl fmt::Debug for RawStatusClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawStatusClass({:?})", self.decode())
    }
}

/// Wire-safe, zero-copy wrapper for **Status-Detail** (1 byte on the wire).
///
/// Note: decoding requires the corresponding `StatusClass` to interpret the
/// byte.
#[repr(transparent)]
#[derive(
    Copy, Clone, PartialEq, Eq, Default, FromBytes, IntoBytes, KnownLayout, Immutable,
)]
pub struct RawStatusDetail(u8);

impl RawStatusDetail {
    /// Returns the raw 8-bit value of the status detail.
    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Creates a new `RawStatusDetail` from a raw 8-bit value.
    #[inline]
    pub const fn from_raw(v: u8) -> Self {
        Self(v)
    }

    /// Decodes the raw value into a `StatusDetail` enum, given the status
    /// class.
    #[inline]
    pub fn decode_with_class(self, class: StatusClass) -> Result<StatusDetail> {
        StatusDetail::try_from((class, self.0))
    }

    /// Encodes a `StatusDetail` enum into the raw value.
    #[inline]
    pub fn encode(&mut self, d: StatusDetail) {
        self.0 = u8::from(d);
    }
}

impl fmt::Debug for RawStatusDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawStatusDetail(0x{:02x})", self.0)
    }
}

/// A helper struct for handling the `StatusClass` and `StatusDetail` pair
/// together.
#[derive(Copy, Clone, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
pub struct RawStatusPair {
    /// The status class.
    pub class: RawStatusClass,
    /// The status detail.
    pub detail: RawStatusDetail,
}

impl Default for RawStatusPair {
    fn default() -> Self {
        Self::new()
    }
}

impl RawStatusPair {
    /// Creates a new `RawStatusPair` with default values.
    #[inline]
    pub fn new() -> Self {
        Self {
            class: RawStatusClass::default(),
            detail: RawStatusDetail::default(),
        }
    }

    /// Decodes the raw pair into `StatusClass` and `StatusDetail` enums.
    #[inline]
    pub fn decode(self) -> Result<(StatusClass, StatusDetail)> {
        let class = self.class.decode();
        let detail = self.detail.decode_with_class(class)?;
        Ok((class, detail))
    }

    /// Encodes `StatusClass` and `StatusDetail` enums into the raw pair.
    #[inline]
    pub fn encode(&mut self, class: StatusClass, detail: StatusDetail) -> Result<()> {
        // sanity check: detail must match class (optional, but helps catch bugs)
        match (class, &detail) {
            (StatusClass::Success, StatusDetail::Success(_))
            | (StatusClass::Redirection, StatusDetail::Redirection(_))
            | (StatusClass::InitiatorError, StatusDetail::InitiatorErr(_))
            | (StatusClass::TargetError, StatusDetail::TargetErr(_)) => {},
            _ => bail!("StatusDetail does not match StatusClass"),
        }
        self.class.encode(class);
        self.detail.encode(detail);
        Ok(())
    }
}

impl fmt::Debug for RawStatusPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.decode() {
            Ok((c, d)) => write!(f, "RawStatusPair({:?}, {:?})", c, d),
            Err(_) => write!(
                f,
                "RawStatusPair(class={:?}, detail=0x{:02x})",
                self.class.decode(),
                self.detail.raw()
            ),
        }
    }
}
