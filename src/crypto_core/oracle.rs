//! Mock payment oracle and integer token bucket (CRYPTO_SPEC.md section 7).
//!
//! A closed, local simulation of an issuer verifier over three hard-coded synthetic
//! records. Time is injected as `now_ms`; this module never reads a clock. The CVVs are
//! computed with `compute_cvv`, never stored. Teaching point: distinct messages leak
//! which PANs exist, and an unthrottled `Invalid CVV` lets an attacker walk all 1000
//! CVVs. A client-side limiter is demonstration-only, because client code is
//! attacker-controlled.

use crate::crypto_core::cvv::compute_cvv;
use crate::crypto_core::error::CryptoError;
use crate::crypto_core::types::{Cvk, Expiry, Pan16, ServiceCode};

/// Demo token bucket capacity.
pub const DEFAULT_BUCKET_CAPACITY: u32 = 5;
/// Demo refill interval: one token per 12 seconds.
pub const DEFAULT_REFILL_INTERVAL_MS: u32 = 12_000;

/// Fixed synthetic CVK used by the oracle's issuer records.
pub const ORACLE_CVK_HEX: &str = crate::crypto_core::types::PUBLIC_TEST_CVK_HEX;
/// Service code of the oracle's records (CVV2).
pub const ORACLE_SERVICE_CODE: &str = "000";
/// The three synthetic issuer records (all use allowed test BINs).
pub const ORACLE_RECORD_PANS: [&str; 3] =
    ["4242424242424242", "5555555555554444", "4000000000000002"];

/// Integer, deterministic token bucket with injected time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucket {
    capacity: u32,
    refill_interval_ms: u32,
    tokens: u32,
    last_refill_ms: u64,
}

impl TokenBucket {
    /// A full bucket. `capacity` and `refill_interval_ms` must both be above zero.
    pub fn new(capacity: u32, refill_interval_ms: u32, now_ms: u64) -> Result<Self, CryptoError> {
        if capacity == 0 || refill_interval_ms == 0 {
            return Err(CryptoError::InvalidBucketConfig);
        }
        Ok(Self {
            capacity,
            refill_interval_ms,
            tokens: capacity,
            last_refill_ms: now_ms,
        })
    }

    #[must_use]
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    #[must_use]
    pub fn refill_interval_ms(&self) -> u32 {
        self.refill_interval_ms
    }

    /// Tokens currently in the bucket (before any refill the next call would apply).
    #[must_use]
    pub fn tokens(&self) -> u32 {
        self.tokens
    }

    /// Take one token if available (section 7.2). A clock that moves backwards counts as
    /// zero elapsed time and never refunds tokens.
    pub fn try_acquire(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        let interval = u64::from(self.refill_interval_ms);
        let n = elapsed / interval;
        let refilled = u64::from(self.tokens)
            .saturating_add(n)
            .min(u64::from(self.capacity));
        self.tokens = u32::try_from(refilled).unwrap_or(self.capacity);
        if self.tokens == self.capacity {
            self.last_refill_ms = now_ms;
        } else {
            self.last_refill_ms = self
                .last_refill_ms
                .saturating_add(n.saturating_mul(interval));
        }
        if self.tokens > 0 {
            self.tokens = self.tokens.saturating_sub(1);
            true
        } else {
            false
        }
    }
}

/// Oracle behaviour (section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleMode {
    /// Distinct error messages, no throttling.
    Vulnerable,
    /// Uniform decline text, token-bucket throttling.
    Hardened,
}

/// What the attacker view is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleResponse {
    CardNotFound,
    InvalidCvv,
    Approved,
    TransactionDeclined,
}

impl OracleResponse {
    /// The exact text shown in the attacker view.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::CardNotFound => "Card Not Found",
            Self::InvalidCvv => "Invalid CVV",
            Self::Approved => "Approved",
            Self::TransactionDeclined => "Transaction Declined",
        }
    }
}

/// Internal reason, for the instructor/metrics panel only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleReason {
    NotFound,
    BadCvv,
    RateLimited,
    Approved,
}

/// Result of one verification request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleOutcome {
    /// Attacker view.
    pub response: OracleResponse,
    /// Instructor/metrics view.
    pub reason: OracleReason,
}

fn outcome(mode: OracleMode, reason: OracleReason) -> OracleOutcome {
    let response = match (mode, reason) {
        (_, OracleReason::Approved) => OracleResponse::Approved,
        (OracleMode::Vulnerable, OracleReason::NotFound) => OracleResponse::CardNotFound,
        (OracleMode::Vulnerable, OracleReason::BadCvv) => OracleResponse::InvalidCvv,
        (OracleMode::Vulnerable, OracleReason::RateLimited) => OracleResponse::TransactionDeclined,
        (OracleMode::Hardened, _) => OracleResponse::TransactionDeclined,
    };
    OracleOutcome { response, reason }
}

/// The mock issuer verifier. Holds only the limiter state; no persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockOracle {
    bucket: TokenBucket,
}

impl MockOracle {
    /// An oracle with the demo limiter (capacity 5, one token per 12 s), full at `now_ms`.
    pub fn new(now_ms: u64) -> Result<Self, CryptoError> {
        Ok(Self {
            bucket: TokenBucket::new(DEFAULT_BUCKET_CAPACITY, DEFAULT_REFILL_INTERVAL_MS, now_ms)?,
        })
    }

    /// An oracle with a caller-supplied limiter.
    #[must_use]
    pub fn with_bucket(bucket: TokenBucket) -> Self {
        Self { bucket }
    }

    #[must_use]
    pub fn bucket(&self) -> &TokenBucket {
        &self.bucket
    }

    /// Verify one request. Hardened mode consults the limiter first, and a refused
    /// request gets the same outward response as any other decline. Vulnerable mode
    /// never touches the limiter. The only error is a cipher failure.
    pub fn verify(
        &mut self,
        mode: OracleMode,
        pan: &Pan16,
        expiry: &Expiry,
        cvv_text: &str,
        now_ms: u64,
    ) -> Result<OracleOutcome, CryptoError> {
        if mode == OracleMode::Hardened && !self.bucket.try_acquire(now_ms) {
            return Ok(outcome(mode, OracleReason::RateLimited));
        }
        let known = ORACLE_RECORD_PANS.iter().any(|p| *p == pan.as_str());
        if !known {
            return Ok(outcome(mode, OracleReason::NotFound));
        }
        let cvk = Cvk::parse(ORACLE_CVK_HEX)?;
        let svc = ServiceCode::parse(ORACLE_SERVICE_CODE)?;
        let trace = compute_cvv(pan, expiry, &svc, &cvk)?;
        let reason = if trace.cvv.as_str() == cvv_text {
            OracleReason::Approved
        } else {
            OracleReason::BadCvv
        };
        Ok(outcome(mode, reason))
    }
}
