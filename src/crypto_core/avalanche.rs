//! Bit mutations, Hamming distance and DES parity helpers for the Avalanche Lab
//! (CRYPTO_SPEC.md section 6).
//!
//! Bit numbering for CVK mutations counts from the most significant bit of byte 0:
//! byte = `index / 8`, mask = `0x80 >> (index % 8)`. DES ignores the least significant
//! bit of every key byte (indices with `index % 8 == 7`), so flipping one never changes
//! any output. A mutated PAN is not required to be Luhn-valid (decision D1).

use alloc::string::String;

use crate::crypto_core::cvv::{CvvTrace, compute_cvv};
use crate::crypto_core::error::CryptoError;
use crate::crypto_core::types::{Cvk, Expiry, Pan16, ServiceCode};

const CVK_HEX_DIGITS: usize = 32;
const PAN_DIGITS: usize = 16;

/// Mask of the DES parity bit inside one key byte (its least significant bit).
/// Equivalent to the bit indices selected by `is_des_parity_bit`.
const PARITY_MASK: u8 = 0x01;

/// True when CVK bit `index` (0 = most significant bit of byte 0) is a DES parity bit.
#[must_use]
pub const fn is_des_parity_bit(index: usize) -> bool {
    index % 8 == 7
}

/// Number of differing bits between two 8-byte blocks, `0..=64`.
#[must_use]
pub fn hamming_bits(a: &[u8; 8], b: &[u8; 8]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones())
        .sum()
}

fn xor8(a: &[u8; 8], b: &[u8; 8]) -> [u8; 8] {
    core::array::from_fn(|i| {
        a.get(i).copied().unwrap_or_default() ^ b.get(i).copied().unwrap_or_default()
    })
}

fn cvk_from_bytes(bytes: &[u8; 16]) -> Result<Cvk, CryptoError> {
    Cvk::parse(&hex::encode_upper(bytes))
}

/// Flip one CVK bit. `index` must be in `0..=127`.
pub fn flip_cvk_bit(cvk: &Cvk, index: usize) -> Result<Cvk, CryptoError> {
    let mut bytes = cvk.to_bytes();
    let byte = bytes
        .get_mut(index / 8)
        .ok_or(CryptoError::InvalidMutation)?;
    *byte ^= 0x80u8 >> (index % 8);
    cvk_from_bytes(&bytes)
}

/// Replace one CVK hex digit. `position` must be in `0..=31`, `digit` a hex digit
/// (either case) that differs from the current one.
pub fn set_cvk_hex_digit(cvk: &Cvk, position: usize, digit: char) -> Result<Cvk, CryptoError> {
    if position >= CVK_HEX_DIGITS {
        return Err(CryptoError::InvalidMutation);
    }
    let new = digit
        .to_digit(16)
        .and_then(|v| u8::try_from(v).ok())
        .ok_or(CryptoError::NonHexKey { position })?;
    let mut bytes = cvk.to_bytes();
    let byte = bytes
        .get_mut(position >> 1)
        .ok_or(CryptoError::InvalidMutation)?;
    let high = position & 1 == 0;
    let current = if high { *byte >> 4 } else { *byte & 0x0F };
    if current == new {
        return Err(CryptoError::InvalidMutation);
    }
    *byte = if high {
        (new << 4) | (*byte & 0x0F)
    } else {
        (*byte & 0xF0) | new
    };
    cvk_from_bytes(&bytes)
}

fn pan_digit_at(pan: &Pan16, position: usize) -> Result<u32, CryptoError> {
    pan.as_str()
        .chars()
        .nth(position)
        .and_then(|c| c.to_digit(10))
        .ok_or(CryptoError::InvalidMutation)
}

fn replace_pan_digit(pan: &Pan16, position: usize, digit: u32) -> Result<Pan16, CryptoError> {
    let new_char = char::from_digit(digit, 10).ok_or(CryptoError::InvalidMutation)?;
    let text: String = pan
        .as_str()
        .chars()
        .enumerate()
        .map(|(i, c)| if i == position { new_char } else { c })
        .collect();
    Pan16::parse(&text)
}

/// Replace one PAN digit. `position` in `0..=15`, `digit` in `0..=9` and different from
/// the current digit.
pub fn set_pan_digit(pan: &Pan16, position: usize, digit: u8) -> Result<Pan16, CryptoError> {
    if position >= PAN_DIGITS || digit > 9 {
        return Err(CryptoError::InvalidMutation);
    }
    let current = pan_digit_at(pan, position)?;
    if current == u32::from(digit) {
        return Err(CryptoError::InvalidMutation);
    }
    replace_pan_digit(pan, position, u32::from(digit))
}

/// Flip one bit of one PAN digit's nibble. `position` in `0..=15`; `bit` in `0..=3`
/// where 0 is the least significant bit of the nibble. The flipped nibble must still be
/// a decimal digit (decision D5), otherwise `MutationOutOfDomain`.
pub fn flip_pan_bit(pan: &Pan16, position: usize, bit: u8) -> Result<Pan16, CryptoError> {
    if position >= PAN_DIGITS || bit > 3 {
        return Err(CryptoError::InvalidMutation);
    }
    let current = pan_digit_at(pan, position)?;
    let flipped = current ^ (1u32 << bit);
    if flipped > 9 {
        return Err(CryptoError::MutationOutOfDomain);
    }
    replace_pan_digit(pan, position, flipped)
}

/// One mutation applied to the base inputs by `avalanche_report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    /// Flip CVK bit `index` (0..=127).
    CvkBit { index: usize },
    /// Set CVK hex digit `position` (0..=31) to `digit`.
    CvkHexDigit { position: usize, digit: char },
    /// Set PAN digit `position` (0..=15) to `digit` (0..=9).
    PanDigit { position: usize, digit: u8 },
    /// Flip bit `bit` (0..=3, 0 = least significant) of PAN digit `position`.
    PanBit { position: usize, bit: u8 },
}

/// Side-by-side result of the original and the mutated computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvalancheReport {
    pub original: CvvTrace,
    pub mutated: CvvTrace,
    pub step3_original: [u8; 8],
    pub step3_mutated: [u8; 8],
    /// `step3_original XOR step3_mutated`.
    pub xor: [u8; 8],
    /// Differing bits between the two Step 3 values, `0..=64`.
    pub hamming_bits: u32,
    pub cvv_original: String,
    pub cvv_mutated: String,
    pub cvv_changed: bool,
    /// True when the CVK changed and every changed bit is a DES parity bit.
    pub mutation_was_parity_bit: bool,
}

/// True when `a` and `b` differ, and only in DES parity bits.
fn only_parity_bits_differ(a: &Cvk, b: &Cvk) -> bool {
    let mut any = false;
    for (x, y) in a.to_bytes().iter().zip(b.to_bytes().iter()) {
        let diff = x ^ y;
        if diff & !PARITY_MASK != 0 {
            return false;
        }
        if diff != 0 {
            any = true;
        }
    }
    any
}

/// Apply `mutation` to the base inputs and compare both computations stage by stage.
pub fn avalanche_report(
    pan: &Pan16,
    expiry: &Expiry,
    svc: &ServiceCode,
    cvk: &Cvk,
    mutation: &Mutation,
) -> Result<AvalancheReport, CryptoError> {
    let (mutated_pan, mutated_cvk) = match *mutation {
        Mutation::CvkBit { index } => (pan.clone(), flip_cvk_bit(cvk, index)?),
        Mutation::CvkHexDigit { position, digit } => {
            (pan.clone(), set_cvk_hex_digit(cvk, position, digit)?)
        }
        Mutation::PanDigit { position, digit } => {
            (set_pan_digit(pan, position, digit)?, cvk.clone())
        }
        Mutation::PanBit { position, bit } => (flip_pan_bit(pan, position, bit)?, cvk.clone()),
    };

    let original = compute_cvv(pan, expiry, svc, cvk)?;
    let mutated = compute_cvv(&mutated_pan, expiry, svc, &mutated_cvk)?;

    let step3_original = original.step3;
    let step3_mutated = mutated.step3;
    let cvv_original = original.cvv.clone();
    let cvv_mutated = mutated.cvv.clone();

    Ok(AvalancheReport {
        xor: xor8(&step3_original, &step3_mutated),
        hamming_bits: hamming_bits(&step3_original, &step3_mutated),
        cvv_changed: cvv_original != cvv_mutated,
        mutation_was_parity_bit: only_parity_bits_differ(cvk, &mutated_cvk),
        step3_original,
        step3_mutated,
        cvv_original,
        cvv_mutated,
        original,
        mutated,
    })
}
