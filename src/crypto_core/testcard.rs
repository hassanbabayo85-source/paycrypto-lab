//! Synthetic test card assembly (sandbox only).
//!
//! A pure function of its arguments: both entropy buffers and the current year are passed
//! in. CVVs come from the real `compute_cvv` with the public test key.

use alloc::format;
use alloc::string::String;

use crate::crypto_core::cvv::compute_cvv;
use crate::crypto_core::error::CryptoError;
use crate::crypto_core::luhn::{generate_sandbox_pan, luhn_valid};
use crate::crypto_core::types::{Cvk, Expiry, PUBLIC_TEST_CVK_HEX, Pan16, ServiceCode, TestBin};

/// Service code used for the CVV2 value.
pub const CVV2_SERVICE_CODE: &str = "000";
/// Service code used for the CVV1 value.
pub const CVV1_SERVICE_CODE: &str = "101";

/// Largest multiple of 12 that fits in a byte; higher bytes are rejected to avoid bias.
const MONTH_ACCEPT_BELOW: u8 = 252;
/// Largest multiple of 5 that fits in a byte.
const YEAR_ACCEPT_BELOW: u8 = 255;
/// The expiry year is 1 to this many years after the current year.
const MAX_YEARS_AHEAD: u8 = 5;

/// Every field of one synthetic test card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCard {
    pub pan: Pan16,
    pub expiry: Expiry,
    pub cvv2: String,
    pub cvv1: String,
    pub luhn_valid: bool,
}

/// A future `YYMM` expiry from rejection-sampled bytes: month first, then year offset.
fn synthetic_expiry(entropy: &[u8], current_year: u16) -> Result<Expiry, CryptoError> {
    let short = |available| CryptoError::InsufficientEntropy {
        needed: 2,
        available,
    };
    let mut bytes = entropy.iter().copied();
    let month_byte = bytes
        .find(|&b| b < MONTH_ACCEPT_BELOW)
        .ok_or_else(|| short(0))?;
    let year_byte = bytes
        .find(|&b| b < YEAR_ACCEPT_BELOW)
        .ok_or_else(|| short(1))?;
    let month = month_byte % 12 + 1;
    let ahead = year_byte % MAX_YEARS_AHEAD + 1;
    let year = (u32::from(current_year) + u32::from(ahead)) % 100;
    Expiry::parse(&format!("{year:02}{month:02}"))
}

/// Build one synthetic test card for a sandbox test BIN.
pub fn build_test_card(
    bin: TestBin,
    pan_entropy: &[u8],
    expiry_entropy: &[u8],
    current_year: u16,
) -> Result<TestCard, CryptoError> {
    let pan = generate_sandbox_pan(bin, pan_entropy)?;
    let expiry = synthetic_expiry(expiry_entropy, current_year)?;
    let cvk = Cvk::parse(PUBLIC_TEST_CVK_HEX)?;
    let cvv = |service: &str| -> Result<String, CryptoError> {
        let service = ServiceCode::parse(service)?;
        Ok(compute_cvv(&pan, &expiry, &service, &cvk)?.cvv)
    };
    let cvv2 = cvv(CVV2_SERVICE_CODE)?;
    let cvv1 = cvv(CVV1_SERVICE_CODE)?;
    let luhn_valid = luhn_valid(&pan);
    Ok(TestCard {
        pan,
        expiry,
        cvv2,
        cvv1,
        luhn_valid,
    })
}
