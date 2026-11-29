//! `CryptoError` (CRYPTO_SPEC.md section 8).
//!
//! Messages carry lengths, positions and categories only. They never contain key or PAN
//! text, so an error can be logged or shown without leaking what the user typed.
//! `position` fields are 0-based character indices; `Display` shows them 1-based.

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// CVK text is not exactly `expected_hex` (32) characters.
    InvalidKeyLength { expected_hex: usize, actual: usize },
    /// A CVK character is not `[0-9A-Fa-f]` (first offender).
    NonHexKey { position: usize },
    /// PAN length outside `min..=max` (16..=16 for `Pan16`, 12..=19 for `LuhnPan`).
    InvalidPanLength {
        min: usize,
        max: usize,
        actual: usize,
    },
    /// A PAN character is not an ASCII digit (first offender).
    NonNumericPan { position: usize },
    /// Expiry text is not exactly 4 characters.
    InvalidExpiryLength { actual: usize },
    /// An expiry character is not an ASCII digit (first offender).
    NonNumericExpiry { position: usize },
    /// Expiry month is outside 01..=12.
    InvalidExpiryMonth,
    /// Service code is not exactly 3 ASCII digits.
    InvalidServiceCode,
    /// BIN is not one of the four test BINs.
    InvalidBin,
    /// Fewer than `needed` usable digits could be drawn from the entropy buffer.
    InsufficientEntropy { needed: usize, available: usize },
    /// Mutation position/bit out of range, or a no-op substitution.
    InvalidMutation,
    /// Mutation would produce a non-decimal PAN nibble (decision D5).
    MutationOutOfDomain,
    /// Token bucket with zero capacity or zero refill interval.
    InvalidBucketConfig,
    /// The cipher crate rejected a key (not expected for 8/16-byte keys).
    CipherInit,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength {
                expected_hex,
                actual,
            } => write!(
                f,
                "Key must be exactly {expected_hex} hex characters (got {actual})."
            ),
            Self::NonHexKey { position } => write!(
                f,
                "Key character {} is not a hex digit (0-9, A-F).",
                position + 1
            ),
            Self::InvalidPanLength { min, max, actual } => {
                if min == max {
                    write!(f, "PAN must be exactly {min} digits (got {actual}).")
                } else {
                    write!(f, "PAN must be {min} to {max} digits (got {actual}).")
                }
            }
            Self::NonNumericPan { position } => {
                write!(f, "PAN character {} is not a digit (0-9).", position + 1)
            }
            Self::InvalidExpiryLength { actual } => {
                write!(f, "Expiry must be 4 digits, YYMM (got {actual}).")
            }
            Self::NonNumericExpiry { position } => {
                write!(f, "Expiry character {} is not a digit (0-9).", position + 1)
            }
            Self::InvalidExpiryMonth => write!(f, "Expiry month must be 01 to 12."),
            Self::InvalidServiceCode => write!(f, "Service code must be exactly 3 digits."),
            Self::InvalidBin => write!(
                f,
                "BIN must be one of the sandbox test BINs (400000, 424242, 555555, 408408)."
            ),
            Self::InsufficientEntropy { needed, available } => write!(
                f,
                "Not enough random input: needed {needed} usable digits, got {available}."
            ),
            Self::InvalidMutation => write!(f, "That mutation is out of range or changes nothing."),
            Self::MutationOutOfDomain => {
                write!(f, "That bit flip would produce a non-decimal PAN digit.")
            }
            Self::InvalidBucketConfig => {
                write!(
                    f,
                    "Token bucket capacity and refill interval must be above zero."
                )
            }
            Self::CipherInit => write!(f, "The cipher could not be initialised with that key."),
        }
    }
}

impl core::error::Error for CryptoError {}
