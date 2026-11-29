//! Luhn check, step-by-step trace, check-digit computation and sandbox PAN generation
//! (CRYPTO_SPEC.md section 3).
//!
//! Everything here is a pure function of its arguments. Randomness arrives as an
//! `&[u8]` entropy buffer; this module never calls `getrandom`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto_core::error::CryptoError;
use crate::crypto_core::types::{LuhnPan, Pan16, TestBin};

/// Number of random digits between the 6-digit BIN and the check digit.
pub const SANDBOX_RANDOM_DIGITS: usize = 9;

/// Entropy bytes at or above this value are rejected. 250 is the largest multiple of 10
/// that is at most 256, so accepting only `b < 250` and taking `b % 10` is bias-free.
pub const ENTROPY_ACCEPT_BELOW: u8 = 250;

/// A validated all-ASCII-digit string the Luhn functions can work on.
pub trait DigitString {
    fn as_digit_str(&self) -> &str;
}

impl DigitString for Pan16 {
    fn as_digit_str(&self) -> &str {
        self.as_str()
    }
}

impl DigitString for LuhnPan {
    fn as_digit_str(&self) -> &str {
        self.as_str()
    }
}

/// One row of the Luhn step-by-step table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuhnDigit {
    /// 0-based index from the left.
    pub index: usize,
    /// Position from the right; the check digit is position 1.
    pub position_from_right: usize,
    pub digit: u8,
    /// True when `position_from_right` is even.
    pub doubled: bool,
    /// `2 * digit` when doubled, otherwise the digit itself.
    pub after_doubling: u8,
    /// `after_doubling - 9` when it exceeds 9, otherwise unchanged.
    pub after_adjust: u8,
}

/// The full trace plus the totals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuhnTrace {
    pub digits: Vec<LuhnDigit>,
    pub sum: u32,
    pub sum_mod_10: u32,
}

impl LuhnTrace {
    /// A number is Luhn-valid iff the sum is a multiple of 10.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.sum_mod_10 == 0
    }
}

/// Numeric value of a digit character. Callers pass only validated ASCII digits.
fn digit_value(c: char) -> u8 {
    c.to_digit(10)
        .and_then(|v| u8::try_from(v).ok())
        .unwrap_or_default()
}

/// The single place the doubling rule lives; used by both the trace and the check digit.
fn step(index: usize, digit: u8, position_from_right: usize) -> LuhnDigit {
    let doubled = position_from_right & 1 == 0;
    let after_doubling = if doubled {
        digit.saturating_mul(2)
    } else {
        digit
    };
    let after_adjust = if after_doubling > 9 {
        after_doubling - 9
    } else {
        after_doubling
    };
    LuhnDigit {
        index,
        position_from_right,
        digit,
        doubled,
        after_doubling,
        after_adjust,
    }
}

/// Step-by-step Luhn trace of a validated PAN (section 3.1).
#[must_use]
pub fn luhn_trace<P: DigitString>(pan: &P) -> LuhnTrace {
    let text = pan.as_digit_str();
    let n = text.chars().count();
    let digits: Vec<LuhnDigit> = text
        .chars()
        .enumerate()
        .map(|(index, c)| step(index, digit_value(c), n - index))
        .collect();
    let sum: u32 = digits.iter().map(|d| u32::from(d.after_adjust)).sum();
    LuhnTrace {
        digits,
        sum,
        sum_mod_10: sum % 10,
    }
}

/// Luhn validity of a validated PAN. Kept separate from construction (decision D1).
#[must_use]
pub fn luhn_valid<P: DigitString>(pan: &P) -> bool {
    luhn_trace(pan).is_valid()
}

/// Check digit for a payload of 11 to 18 digits, i.e. a 12 to 19 digit PAN without its
/// last digit (section 3.2). Order: length, then character class.
pub fn luhn_check_digit(payload: &str) -> Result<u8, CryptoError> {
    let n = payload.chars().count();
    let min = LuhnPan::MIN_LEN - 1;
    let max = LuhnPan::MAX_LEN - 1;
    if !(min..=max).contains(&n) {
        return Err(CryptoError::InvalidPanLength {
            min,
            max,
            actual: n,
        });
    }
    if let Some(position) = payload.chars().position(|c| !c.is_ascii_digit()) {
        return Err(CryptoError::NonNumericPan { position });
    }
    // The absent check digit is position 1, so the payload's last digit is position 2.
    let sum: u32 = payload
        .chars()
        .enumerate()
        .map(|(index, c)| u32::from(step(index, digit_value(c), n + 1 - index).after_adjust))
        .sum();
    // (10 - sum mod 10) mod 10 is always 0..=9, so the cast cannot truncate.
    Ok(((10 - sum % 10) % 10) as u8)
}

/// Sandbox PAN: `bin` + 9 random digits + Luhn check digit (section 3.3).
///
/// Each entropy byte `b` is accepted only if `b < 250` (rejection sampling), giving the
/// digit `b % 10`. Bytes after the ninth accepted digit are ignored. If the buffer yields
/// fewer than 9 digits the result is `InsufficientEntropy`, never a panic.
pub fn generate_sandbox_pan(bin: TestBin, entropy: &[u8]) -> Result<Pan16, CryptoError> {
    let random_digits: String = entropy
        .iter()
        .copied()
        .filter(|&b| b < ENTROPY_ACCEPT_BELOW)
        .map(|b| char::from(b'0' + b % 10))
        .take(SANDBOX_RANDOM_DIGITS)
        .collect();
    let available = random_digits.chars().count();
    if available < SANDBOX_RANDOM_DIGITS {
        return Err(CryptoError::InsufficientEntropy {
            needed: SANDBOX_RANDOM_DIGITS,
            available,
        });
    }
    let mut payload = String::from(bin.as_str());
    payload.push_str(&random_digits);
    let check = luhn_check_digit(&payload)?;
    payload.push(char::from(b'0' + check));
    Pan16::parse(&payload)
}
