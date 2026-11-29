//! Pure, deterministic cryptographic logic. No `leptos`, `web-sys`, `js-sys`, `getrandom`
//! or clocks: randomness and time arrive as arguments (ARCHITECTURE.md section 3).
#![deny(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

pub mod avalanche;
pub mod cvv;
pub mod decimalize;
pub mod error;
pub mod luhn;
pub mod oracle;
pub mod types;

pub use error::CryptoError;
pub use types::{Cvk, Expiry, LuhnPan, Pan16, ServiceCode, TestBin};
