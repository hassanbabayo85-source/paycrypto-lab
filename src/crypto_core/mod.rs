//! Pure, deterministic cryptographic logic. No `leptos`, `web-sys`, `js-sys`, `getrandom`
//! or clocks: randomness and time arrive as arguments (ARCHITECTURE.md section 3).
#![deny(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

pub mod avalanche;
pub mod cvv;
pub mod decimalize;
pub mod error;
pub mod luhn;
pub mod oracle;
pub mod testcard;
pub mod types;

pub use avalanche::{
    AvalancheReport, Mutation, avalanche_report, flip_cvk_bit, flip_pan_bit, hamming_bits,
    is_des_parity_bit, set_cvk_hex_digit, set_pan_digit,
};
pub use cvv::{CvvTrace, compute_cvv};
pub use decimalize::{Decimalization, decimalize};
pub use error::CryptoError;
pub use luhn::{
    DigitString, LuhnDigit, LuhnTrace, generate_sandbox_pan, luhn_check_digit, luhn_trace,
    luhn_valid,
};
pub use oracle::{
    DEFAULT_BUCKET_CAPACITY, DEFAULT_REFILL_INTERVAL_MS, MockOracle, ORACLE_CVK_HEX,
    ORACLE_RECORD_PANS, ORACLE_SERVICE_CODE, OracleMode, OracleOutcome, OracleReason,
    OracleResponse, TokenBucket,
};
pub use testcard::{TestCard, build_test_card};
pub use types::{Cvk, Expiry, LuhnPan, PUBLIC_TEST_CVK_HEX, Pan16, ServiceCode, TestBin};
