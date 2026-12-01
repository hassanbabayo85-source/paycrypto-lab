//! Validated input newtypes (CRYPTO_SPEC.md section 2): parse once, then pass the typed value.
//!
//! Check order is deterministic: length, then character class, then range. The first
//! failing check wins. Lengths are counted in `char`s and digits are ASCII only, so
//! full-width and Arabic-Indic digits are rejected. Input is never trimmed.

use alloc::string::String;
use core::fmt;

use crate::crypto_core::error::CryptoError;

/// Index of the first character that is not an ASCII digit.
fn first_non_digit(s: &str) -> Option<usize> {
    s.chars().position(|c| !c.is_ascii_digit())
}

/// Value of an all-ASCII-digit slice, e.g. "28" -> 28. Callers validate the digits first.
fn digits_value(s: &str) -> u8 {
    s.bytes().fold(0u8, |acc, b| {
        acc.saturating_mul(10).saturating_add(b.wrapping_sub(b'0'))
    })
}

/// 16 ASCII digits. Luhn is deliberately NOT checked here (decision D1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pan16(String);

impl Pan16 {
    pub const LEN: usize = 16;

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let actual = s.chars().count();
        if actual != Self::LEN {
            return Err(CryptoError::InvalidPanLength {
                min: Self::LEN,
                max: Self::LEN,
                actual,
            });
        }
        if let Some(position) = first_non_digit(s) {
            return Err(CryptoError::NonNumericPan { position });
        }
        Ok(Self(String::from(s)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 12 to 19 ASCII digits (Luhn Inspector only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuhnPan(String);

impl LuhnPan {
    pub const MIN_LEN: usize = 12;
    pub const MAX_LEN: usize = 19;

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let actual = s.chars().count();
        if !(Self::MIN_LEN..=Self::MAX_LEN).contains(&actual) {
            return Err(CryptoError::InvalidPanLength {
                min: Self::MIN_LEN,
                max: Self::MAX_LEN,
                actual,
            });
        }
        if let Some(position) = first_non_digit(s) {
            return Err(CryptoError::NonNumericPan { position });
        }
        Ok(Self(String::from(s)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Card expiry `YYMM`: 4 ASCII digits, `MM` in 01..=12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expiry {
    text: String,
    year: u8,
    month: u8,
}

impl Expiry {
    pub const LEN: usize = 4;

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let actual = s.chars().count();
        if actual != Self::LEN {
            return Err(CryptoError::InvalidExpiryLength { actual });
        }
        if let Some(position) = first_non_digit(s) {
            return Err(CryptoError::NonNumericExpiry { position });
        }
        let year = s.get(0..2).map_or(0, digits_value);
        let month = s.get(2..4).map_or(0, digits_value);
        if !(1..=12).contains(&month) {
            return Err(CryptoError::InvalidExpiryMonth);
        }
        Ok(Self {
            text: String::from(s),
            year,
            month,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Two-digit year `YY` (0..=99).
    #[must_use]
    pub fn year(&self) -> u8 {
        self.year
    }

    /// Month `MM` (1..=12).
    #[must_use]
    pub fn month(&self) -> u8 {
        self.month
    }
}

/// 3 ASCII digits (`000` = CVV2, `101` = CVV1 are the presets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCode(String);

impl ServiceCode {
    pub const LEN: usize = 3;

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        if s.chars().count() != Self::LEN || first_non_digit(s).is_some() {
            return Err(CryptoError::InvalidServiceCode);
        }
        Ok(Self(String::from(s)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Published public test key used across the sandbox. Never a real key.
pub const PUBLIC_TEST_CVK_HEX: &str = "0123456789ABCDEFFEDCBA9876543210";

/// 16-byte double-length DES key `K1 || K2` from exactly 32 hex characters.
/// `Debug` is redacted so a key never lands in a log or test failure message.
#[derive(Clone, PartialEq, Eq)]
pub struct Cvk([u8; 16]);

impl Cvk {
    pub const HEX_LEN: usize = 32;

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let actual = s.chars().count();
        if actual != Self::HEX_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected_hex: Self::HEX_LEN,
                actual,
            });
        }
        let mut bytes = [0u8; 16];
        for (position, c) in s.chars().enumerate() {
            // `to_digit(16)` accepts only ASCII 0-9, a-f, A-F.
            let nibble = c
                .to_digit(16)
                .and_then(|v| u8::try_from(v).ok())
                .ok_or(CryptoError::NonHexKey { position })?;
            if let Some(byte) = bytes.get_mut(position >> 1) {
                *byte = if position & 1 == 0 {
                    nibble << 4
                } else {
                    *byte | nibble
                };
            }
        }
        Ok(Self(bytes))
    }

    /// `CVK_A`, bytes 0..8.
    #[must_use]
    pub fn cvk_a(&self) -> [u8; 8] {
        core::array::from_fn(|i| self.0.get(i).copied().unwrap_or_default())
    }

    /// `CVK_B`, bytes 8..16.
    #[must_use]
    pub fn cvk_b(&self) -> [u8; 8] {
        core::array::from_fn(|i| self.0.get(i + 8).copied().unwrap_or_default())
    }

    /// All 16 bytes, `CVK_A || CVK_B`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        self.0
    }

    /// Uppercase hex, 32 characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode_upper(self.0)
    }
}

impl fmt::Debug for Cvk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cvk(<redacted>)")
    }
}

/// One of the four sandbox test BINs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestBin {
    Bin400000,
    Bin424242,
    Bin555555,
    Bin408408,
}

impl TestBin {
    pub const ALL: [Self; 4] = [
        Self::Bin400000,
        Self::Bin424242,
        Self::Bin555555,
        Self::Bin408408,
    ];

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        match s {
            "400000" => Ok(Self::Bin400000),
            "424242" => Ok(Self::Bin424242),
            "555555" => Ok(Self::Bin555555),
            "408408" => Ok(Self::Bin408408),
            _ => Err(CryptoError::InvalidBin),
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bin400000 => "400000",
            Self::Bin424242 => "424242",
            Self::Bin555555 => "555555",
            Self::Bin408408 => "408408",
        }
    }
}
