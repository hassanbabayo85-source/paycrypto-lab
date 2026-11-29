//! Phase 2 milestone 1: platform adapters, exercised natively.

use std::time::Duration;

use paycrypto_lab::crypto_core::{CryptoError, Pan16, TestBin, generate_sandbox_pan, luhn_valid};
use paycrypto_lab::platform::{clock, entropy};

#[test]
fn fill_produces_random_looking_bytes() {
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    assert!(entropy::fill(&mut a).is_ok());
    assert!(entropy::fill(&mut b).is_ok());
    assert_ne!(a, [0u8; 64]);
    assert_ne!(a, b);
}

#[test]
fn fill_accepts_an_empty_buffer() {
    let mut empty: [u8; 0] = [];
    assert!(entropy::fill(&mut empty).is_ok());
}

#[test]
fn entropy_error_text_is_fixed_and_typed() {
    let text = entropy::EntropyError.to_string();
    assert_eq!(text, "The browser could not provide secure random bytes.");
    let as_error: &dyn std::error::Error = &entropy::EntropyError;
    assert_eq!(as_error.to_string(), text);
}

#[test]
fn platform_entropy_feeds_sandbox_pan_generation() -> Result<(), CryptoError> {
    for bin in TestBin::ALL {
        let mut buf = [0u8; 64];
        assert!(entropy::fill(&mut buf).is_ok());
        let pan: Pan16 = generate_sandbox_pan(bin, &buf)?;
        assert!(luhn_valid(&pan));
        assert!(pan.as_str().starts_with(bin.as_str()));
    }
    Ok(())
}

#[test]
fn now_ms_never_goes_backwards() {
    let mut last = clock::now_ms();
    for _ in 0..1000 {
        let now = clock::now_ms();
        assert!(now >= last);
        last = now;
    }
}

#[test]
fn now_ms_advances_with_real_time() {
    let before = clock::now_ms();
    std::thread::sleep(Duration::from_millis(30));
    let after = clock::now_ms();
    assert!(after - before >= 25, "advanced only {} ms", after - before);
}
