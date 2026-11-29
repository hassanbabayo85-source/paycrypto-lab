//! Entropy adapter: the only code that calls `getrandom` (ARCHITECTURE.md section 3).
//!
//! Bytes are handed to `crypto_core` as a plain `&[u8]`. A failure is reported as a typed
//! error and never replaced by weaker randomness. The error text carries no OS detail.

use core::fmt;

/// The platform could not provide random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyError;

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "The browser could not provide secure random bytes.")
    }
}

impl core::error::Error for EntropyError {}

/// Fill `buf` with cryptographically secure random bytes.
pub fn fill(buf: &mut [u8]) -> Result<(), EntropyError> {
    getrandom::fill(buf).map_err(|_| EntropyError)
}
