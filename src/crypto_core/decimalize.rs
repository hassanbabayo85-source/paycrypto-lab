//! CVV Step 4: decimalisation of the 8-byte Step 3 ciphertext (CRYPTO_SPEC.md section 5.2).
//!
//! Visa/MasterCard rule: scan the 16 uppercase hex characters left to right and collect
//! `0-9` in order, then collect `A-F` in order mapped to `0-5`. The two strings are
//! concatenated, so the result is always exactly 16 digits and this step cannot fail.

use alloc::string::String;

/// Every intermediate value of the decimalisation, for the step-by-step UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decimalization {
    /// 16 uppercase hex characters of the Step 3 ciphertext.
    pub step3_hex: String,
    /// The characters `0-9` of `step3_hex`, in order of appearance.
    pub decimal_digits: String,
    /// The letters `A-F` of `step3_hex`, in order of appearance, mapped to `0-5`.
    pub mapped_letters: String,
    /// `decimal_digits` followed by `mapped_letters` (16 digits).
    pub decimalized: String,
    /// The first 3 digits of `decimalized`.
    pub cvv: String,
}

/// Number of digits in the final CVV.
pub const CVV_LEN: usize = 3;

/// Decimalise an 8-byte Step 3 ciphertext.
#[must_use]
pub fn decimalize(step3: &[u8; 8]) -> Decimalization {
    let step3_hex = hex::encode_upper(step3);
    let mut decimal_digits = String::new();
    let mut mapped_letters = String::new();
    for c in step3_hex.chars() {
        match c.to_digit(16) {
            Some(v) if v < 10 => decimal_digits.push(c),
            // A..F are 10..15 and map to 0..5.
            Some(v) => mapped_letters.extend(char::from_digit(v - 10, 10)),
            None => {}
        }
    }
    let mut decimalized = String::with_capacity(16);
    decimalized.push_str(&decimal_digits);
    decimalized.push_str(&mapped_letters);
    let cvv: String = decimalized.chars().take(CVV_LEN).collect();
    Decimalization {
        step3_hex,
        decimal_digits,
        mapped_letters,
        decimalized,
        cvv,
    }
}
