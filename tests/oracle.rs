//! Milestone 6: token bucket and mock oracle (CRYPTO_SPEC.md section 7, property 13).

use paycrypto_lab::crypto_core::{
    CryptoError, Cvk, Expiry, MockOracle, ORACLE_CVK_HEX, ORACLE_RECORD_PANS, OracleMode,
    OracleReason, OracleResponse, Pan16, ServiceCode, TokenBucket, compute_cvv,
};

const KNOWN_PAN: &str = "4242424242424242";

fn pan(s: &str) -> Result<Pan16, CryptoError> {
    Pan16::parse(s)
}

fn expiry() -> Result<Expiry, CryptoError> {
    Expiry::parse("2812")
}

fn true_cvv(pan_text: &str) -> Result<String, CryptoError> {
    let trace = compute_cvv(
        &pan(pan_text)?,
        &expiry()?,
        &ServiceCode::parse("000")?,
        &Cvk::parse(ORACLE_CVK_HEX)?,
    )?;
    Ok(trace.cvv)
}

// ---- token bucket ----

#[test]
fn bucket_config_errors() {
    assert_eq!(
        TokenBucket::new(0, 1000, 0).err(),
        Some(CryptoError::InvalidBucketConfig)
    );
    assert_eq!(
        TokenBucket::new(5, 0, 0).err(),
        Some(CryptoError::InvalidBucketConfig)
    );
    assert!(TokenBucket::new(1, 1, 0).is_ok());
}

#[test]
fn bucket_first_five_succeed_sixth_fails() -> Result<(), CryptoError> {
    let mut b = TokenBucket::new(5, 12_000, 0)?;
    for call in 0..5 {
        assert!(b.try_acquire(0), "call {call}");
    }
    assert!(!b.try_acquire(0));
    assert_eq!(b.tokens(), 0);
    Ok(())
}

#[test]
fn bucket_refills_one_token_per_interval() -> Result<(), CryptoError> {
    let mut b = TokenBucket::new(5, 12_000, 0)?;
    for _ in 0..5 {
        assert!(b.try_acquire(0));
    }
    assert!(!b.try_acquire(11_999));
    assert!(b.try_acquire(12_000));
    assert!(!b.try_acquire(12_000));
    assert!(!b.try_acquire(23_999));
    assert!(b.try_acquire(24_000));
    Ok(())
}

#[test]
fn bucket_never_exceeds_capacity() -> Result<(), CryptoError> {
    let mut b = TokenBucket::new(5, 12_000, 0)?;
    for _ in 0..5 {
        assert!(b.try_acquire(0));
    }
    assert!(b.try_acquire(10_000_000));
    assert_eq!(b.tokens(), 4);
    Ok(())
}

#[test]
fn bucket_backwards_clock_never_refunds_or_panics() -> Result<(), CryptoError> {
    let mut b = TokenBucket::new(5, 12_000, 100_000)?;
    for _ in 0..5 {
        assert!(b.try_acquire(100_000));
    }
    assert!(!b.try_acquire(0));
    assert!(!b.try_acquire(100_000));
    assert!(b.try_acquire(112_000));
    assert!(b.try_acquire(u64::MAX));
    Ok(())
}

// ---- oracle ----

#[test]
fn records_are_approved_with_the_computed_cvv() -> Result<(), CryptoError> {
    assert_eq!(true_cvv("4242424242424242")?, "947");
    assert_eq!(true_cvv("5555555555554444")?, "398");
    for mode in [OracleMode::Vulnerable, OracleMode::Hardened] {
        for record in ORACLE_RECORD_PANS {
            let mut o = MockOracle::new(0)?;
            let out = o.verify(mode, &pan(record)?, &expiry()?, &true_cvv(record)?, 0)?;
            assert_eq!(out.response, OracleResponse::Approved, "{record}");
            assert_eq!(out.reason, OracleReason::Approved, "{record}");
        }
    }
    Ok(())
}

#[test]
fn vulnerable_mode_leaks_distinct_messages() -> Result<(), CryptoError> {
    let mut o = MockOracle::new(0)?;
    let unknown = o.verify(
        OracleMode::Vulnerable,
        &pan("4242424242424241")?,
        &expiry()?,
        "000",
        0,
    )?;
    let wrong = o.verify(
        OracleMode::Vulnerable,
        &pan(KNOWN_PAN)?,
        &expiry()?,
        "ABC",
        0,
    )?;
    assert_eq!(unknown.response.message(), "Card Not Found");
    assert_eq!(unknown.reason, OracleReason::NotFound);
    assert_eq!(wrong.response.message(), "Invalid CVV");
    assert_eq!(wrong.reason, OracleReason::BadCvv);
    Ok(())
}

#[test]
fn hardened_mode_gives_identical_outward_response() -> Result<(), CryptoError> {
    let unknown = MockOracle::new(0)?.verify(
        OracleMode::Hardened,
        &pan("4242424242424241")?,
        &expiry()?,
        "000",
        0,
    )?;
    let wrong =
        MockOracle::new(0)?.verify(OracleMode::Hardened, &pan(KNOWN_PAN)?, &expiry()?, "ABC", 0)?;
    assert_eq!(unknown.response, OracleResponse::TransactionDeclined);
    assert_eq!(unknown.response, wrong.response);
    assert_eq!(unknown.response.message(), "Transaction Declined");
    assert_eq!(unknown.reason, OracleReason::NotFound);
    assert_eq!(wrong.reason, OracleReason::BadCvv);
    Ok(())
}

#[test]
fn wrong_expiry_is_a_wrong_cvv() -> Result<(), CryptoError> {
    let mut o = MockOracle::new(0)?;
    let out = o.verify(
        OracleMode::Vulnerable,
        &pan(KNOWN_PAN)?,
        &Expiry::parse("2901")?,
        "947",
        0,
    )?;
    assert_eq!(out.reason, OracleReason::BadCvv);
    Ok(())
}

#[test]
fn vulnerable_mode_allows_walking_all_1000_cvvs() -> Result<(), CryptoError> {
    let mut o = MockOracle::new(0)?;
    let target = pan(KNOWN_PAN)?;
    let exp = expiry()?;
    let mut approved = 0usize;
    let mut throttled = 0usize;
    for i in 0..1000 {
        let guess = format!("{i:03}");
        let out = o.verify(OracleMode::Vulnerable, &target, &exp, &guess, 0)?;
        if out.reason == OracleReason::Approved {
            approved += 1;
        }
        if out.reason == OracleReason::RateLimited {
            throttled += 1;
        }
    }
    assert_eq!(approved, 1);
    assert_eq!(throttled, 0);
    // The vulnerable mode never touched the limiter.
    assert_eq!(o.bucket().tokens(), o.bucket().capacity());
    Ok(())
}

#[test]
fn hardened_mode_throttles_a_flood() -> Result<(), CryptoError> {
    let mut o = MockOracle::new(0)?;
    let target = pan(KNOWN_PAN)?;
    let exp = expiry()?;
    let mut processed = 0usize;
    let mut limited = 0usize;
    for _ in 0..1000 {
        let out = o.verify(OracleMode::Hardened, &target, &exp, "ABC", 0)?;
        assert_eq!(out.response, OracleResponse::TransactionDeclined);
        if out.reason == OracleReason::BadCvv {
            processed += 1;
        }
        if out.reason == OracleReason::RateLimited {
            limited += 1;
        }
    }
    assert_eq!(processed, 5);
    assert_eq!(limited, 995);

    // One interval later exactly one more request is processed.
    let later = o.verify(OracleMode::Hardened, &target, &exp, "ABC", 12_000)?;
    assert_eq!(later.reason, OracleReason::BadCvv);
    let again = o.verify(OracleMode::Hardened, &target, &exp, "ABC", 12_000)?;
    assert_eq!(again.reason, OracleReason::RateLimited);
    assert_eq!(again.response, later.response);
    Ok(())
}
