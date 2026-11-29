//! Monotonic `now_ms` adapter: the only code that reads a clock (ARCHITECTURE.md
//! section 3). `crypto_core` receives the value as a `u64` argument.
//!
//! wasm32 reads `performance.now()`. Native builds (tests) read a process-start
//! `Instant`. If the browser clock is unavailable or returns a non-finite or negative
//! value, this returns 0: time stays frozen, so a token bucket never refills early.

/// Milliseconds on a monotonic clock, arbitrary origin.
#[cfg(target_arch = "wasm32")]
#[must_use]
pub fn now_ms() -> u64 {
    let ms = web_sys::window()
        .and_then(|w| w.performance())
        .map_or(0.0, |p| p.now());
    if ms.is_finite() && ms > 0.0 {
        ms as u64
    } else {
        0
    }
}

/// Milliseconds on a monotonic clock, arbitrary origin.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn now_ms() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;

    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
