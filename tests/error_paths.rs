//! CRYPTO_SPEC.md section 9, items 6-9: every bad input is a typed `Err`, never a panic.

use paycrypto_lab::crypto_core::{CryptoError, Cvk, Expiry, LuhnPan, Pan16, ServiceCode, TestBin};

const GOOD_KEY: &str = "0123456789ABCDEFFEDCBA9876543210";

fn key_len(actual: usize) -> CryptoError {
    CryptoError::InvalidKeyLength {
        expected_hex: 32,
        actual,
    }
}

fn pan_len(actual: usize) -> CryptoError {
    CryptoError::InvalidPanLength {
        min: 16,
        max: 16,
        actual,
    }
}

// ---- item 6: CVK ----

#[test]
fn cvk_wrong_lengths() {
    assert_eq!(Cvk::parse("").err(), Some(key_len(0)));
    assert_eq!(Cvk::parse(&GOOD_KEY[..31]).err(), Some(key_len(31)));
    let too_long = format!("{GOOD_KEY}0");
    assert_eq!(Cvk::parse(&too_long).err(), Some(key_len(33)));
    let prefixed = format!("0x{GOOD_KEY}");
    assert_eq!(Cvk::parse(&prefixed).err(), Some(key_len(34)));
}

#[test]
fn cvk_non_hex_reports_first_offender() {
    // Each variant keeps the length at exactly 32 characters.
    let g_first = format!("G{}", &GOOD_KEY[1..]);
    assert_eq!(
        Cvk::parse(&g_first).err(),
        Some(CryptoError::NonHexKey { position: 0 })
    );
    let space = format!("{} {}", &GOOD_KEY[..5], &GOOD_KEY[6..]);
    assert_eq!(
        Cvk::parse(&space).err(),
        Some(CryptoError::NonHexKey { position: 5 })
    );
    let zero_x = format!("0x{}", &GOOD_KEY[2..]);
    assert_eq!(
        Cvk::parse(&zero_x).err(),
        Some(CryptoError::NonHexKey { position: 1 })
    );
    let two_bad = format!("{}ZZ{}", &GOOD_KEY[..10], &GOOD_KEY[12..]);
    assert_eq!(
        Cvk::parse(&two_bad).err(),
        Some(CryptoError::NonHexKey { position: 10 })
    );
}

#[test]
fn cvk_rejects_non_ascii_characters() {
    let accented = "\u{e9}".repeat(32);
    assert_eq!(
        Cvk::parse(&accented).err(),
        Some(CryptoError::NonHexKey { position: 0 })
    );
    let fullwidth = format!("\u{ff10}{}", &GOOD_KEY[1..]);
    assert_eq!(
        Cvk::parse(&fullwidth).err(),
        Some(CryptoError::NonHexKey { position: 0 })
    );
}

// ---- item 9: check-order determinism ----

#[test]
fn cvk_length_is_checked_before_character_class() {
    assert_eq!(Cvk::parse(&"G".repeat(31)).err(), Some(key_len(31)));
    assert_eq!(Cvk::parse(&"G".repeat(33)).err(), Some(key_len(33)));
    assert_eq!(
        Cvk::parse(&"G".repeat(32)).err(),
        Some(CryptoError::NonHexKey { position: 0 })
    );
}

#[test]
fn pan_length_is_checked_before_character_class() {
    assert_eq!(Pan16::parse("A23456789012345").err(), Some(pan_len(15)));
    assert_eq!(Pan16::parse("A2345678901234567").err(), Some(pan_len(17)));
}

#[test]
fn expiry_length_is_checked_before_character_class_and_month() {
    assert_eq!(
        Expiry::parse("28A").err(),
        Some(CryptoError::InvalidExpiryLength { actual: 3 })
    );
    assert_eq!(
        Expiry::parse("28A2").err(),
        Some(CryptoError::NonNumericExpiry { position: 2 })
    );
    // Character class beats range: "A800" has a bad month too, but the letter wins.
    assert_eq!(
        Expiry::parse("A800").err(),
        Some(CryptoError::NonNumericExpiry { position: 0 })
    );
}

// ---- item 7: PAN ----

#[test]
fn pan_wrong_lengths() {
    assert_eq!(Pan16::parse("").err(), Some(pan_len(0)));
    assert_eq!(Pan16::parse("424242424242424").err(), Some(pan_len(15)));
    assert_eq!(Pan16::parse("42424242424242424").err(), Some(pan_len(17)));
    // Display formatting is the UI's job to strip: spaces are not accepted by the core.
    assert_eq!(Pan16::parse("4242 4242 4242 4242").err(), Some(pan_len(19)));
}

#[test]
fn pan_non_digits() {
    assert_eq!(
        Pan16::parse("42424242424242A2").err(),
        Some(CryptoError::NonNumericPan { position: 14 })
    );
    assert_eq!(
        Pan16::parse("4242-42424242424").err(),
        Some(CryptoError::NonNumericPan { position: 4 })
    );
}

#[test]
fn pan_rejects_non_ascii_digits() {
    // Full-width digits U+FF14 U+FF12 ... and Arabic-Indic digits U+0664 U+0662 ...
    let fullwidth = "\u{ff14}\u{ff12}".repeat(8);
    assert_eq!(
        Pan16::parse(&fullwidth).err(),
        Some(CryptoError::NonNumericPan { position: 0 })
    );
    let arabic = "\u{664}\u{662}".repeat(8);
    assert_eq!(
        Pan16::parse(&arabic).err(),
        Some(CryptoError::NonNumericPan { position: 0 })
    );
    let late = format!("424242424242424{}", '\u{664}');
    assert_eq!(
        Pan16::parse(&late).err(),
        Some(CryptoError::NonNumericPan { position: 15 })
    );
}

#[test]
fn pan16_accepts_sixteen_digits_without_luhn() {
    let valid = Pan16::parse("4242424242424242");
    assert_eq!(valid.map(|p| p.as_str().len()), Ok(16));
    // Decision D1: a Luhn-invalid PAN is still a valid Pan16.
    assert!(Pan16::parse("4242424242424243").is_ok());
}

#[test]
fn luhn_pan_length_range_is_12_to_19() {
    let range = |actual| CryptoError::InvalidPanLength {
        min: 12,
        max: 19,
        actual,
    };
    assert_eq!(LuhnPan::parse(&"4".repeat(11)).err(), Some(range(11)));
    assert_eq!(LuhnPan::parse(&"4".repeat(20)).err(), Some(range(20)));
    assert!(LuhnPan::parse(&"4".repeat(12)).is_ok());
    assert!(LuhnPan::parse(&"4".repeat(19)).is_ok());
    assert_eq!(
        LuhnPan::parse("42424242424X").err(),
        Some(CryptoError::NonNumericPan { position: 11 })
    );
}

// ---- item 8: expiry and service code ----

#[test]
fn expiry_errors() {
    assert_eq!(
        Expiry::parse("281").err(),
        Some(CryptoError::InvalidExpiryLength { actual: 3 })
    );
    assert_eq!(
        Expiry::parse("").err(),
        Some(CryptoError::InvalidExpiryLength { actual: 0 })
    );
    assert_eq!(
        Expiry::parse("28123").err(),
        Some(CryptoError::InvalidExpiryLength { actual: 5 })
    );
    assert_eq!(
        Expiry::parse("28A2").err(),
        Some(CryptoError::NonNumericExpiry { position: 2 })
    );
    assert_eq!(
        Expiry::parse("2813").err(),
        Some(CryptoError::InvalidExpiryMonth)
    );
    assert_eq!(
        Expiry::parse("2800").err(),
        Some(CryptoError::InvalidExpiryMonth)
    );
    assert_eq!(
        Expiry::parse("\u{ff12}\u{ff18}\u{ff11}\u{ff12}").err(),
        Some(CryptoError::NonNumericExpiry { position: 0 })
    );
}

#[test]
fn expiry_accepts_valid_months_and_exposes_fields() {
    let expiry = Expiry::parse("2812");
    assert_eq!(expiry.as_ref().map(Expiry::year), Ok(28));
    assert_eq!(expiry.as_ref().map(Expiry::month), Ok(12));
    let first = Expiry::parse("0001");
    assert_eq!(first.as_ref().map(Expiry::year), Ok(0));
    assert_eq!(first.as_ref().map(Expiry::month), Ok(1));
    assert!(Expiry::parse("9912").is_ok());
}

#[test]
fn service_code_errors() {
    for bad in ["", "00", "0000", "00A", "\u{ff10}\u{ff10}\u{ff10}", " 000"] {
        assert_eq!(
            ServiceCode::parse(bad).err(),
            Some(CryptoError::InvalidServiceCode),
            "input length {}",
            bad.chars().count()
        );
    }
    assert!(ServiceCode::parse("000").is_ok());
    assert!(ServiceCode::parse("101").is_ok());
}

// ---- BIN and accepted inputs ----

#[test]
fn test_bin_allowlist() {
    for bin in TestBin::ALL {
        assert_eq!(TestBin::parse(bin.as_str()), Ok(bin));
    }
    for bad in ["", "40000", "4242424", "400001", "abcdef", " 400000"] {
        assert_eq!(TestBin::parse(bad), Err(CryptoError::InvalidBin));
    }
}

#[test]
fn cvk_accepts_32_hex_chars_in_either_case_and_normalises() {
    let upper = Cvk::parse(GOOD_KEY).expect("valid key");
    let lower = Cvk::parse(&GOOD_KEY.to_lowercase()).expect("valid key");
    assert_eq!(upper, lower);
    assert_eq!(upper.to_hex(), GOOD_KEY);
    assert_eq!(
        upper.cvk_a(),
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]
    );
    assert_eq!(
        upper.cvk_b(),
        [0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10]
    );
    assert_eq!(upper.to_bytes().len(), 16);
}

// ---- no secrets in messages ----

#[test]
fn error_text_never_contains_the_input() {
    let bad_pan = "4242424242424X42";
    let bad_key = format!("{}Q", &GOOD_KEY[..31]);
    let errors = [
        Pan16::parse(bad_pan).err(),
        Cvk::parse(&bad_key).err(),
        Cvk::parse(GOOD_KEY.get(..20).unwrap_or_default()).err(),
    ];
    for error in errors.into_iter().flatten() {
        let shown = format!("{error} | {error:?}");
        assert!(!shown.contains("4242"), "leaked PAN text: {shown}");
        assert!(!shown.contains("0123"), "leaked key text: {shown}");
    }
}

#[test]
fn cvk_debug_is_redacted() {
    let key = Cvk::parse(GOOD_KEY).expect("valid key");
    let shown = format!("{key:?}");
    assert!(!shown.contains("0123") && !shown.contains("23456789"));
}

#[test]
fn crypto_error_is_a_std_error() {
    fn takes_error<E: core::error::Error>(_: &E) {}
    takes_error(&CryptoError::InvalidBin);
}
