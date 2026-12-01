//! Calendar year adapter: the only code that reads the wall-clock date.
//!
//! wasm32 reads the JS `Date` object, native builds read the system time. Both use UTC.
//! An unusable date is reported as an error and never replaced by a guessed year.

use core::fmt;

/// The platform could not provide a usable date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateError;

impl fmt::Display for DateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "The browser could not provide a usable date.")
    }
}

impl core::error::Error for DateError {}

/// Accept only plausible four-digit years.
fn checked_year(year: u32) -> Result<u16, DateError> {
    u16::try_from(year)
        .ok()
        .filter(|y| (2000..=9999).contains(y))
        .ok_or(DateError)
}

/// The current UTC year.
#[cfg(target_arch = "wasm32")]
pub fn current_year() -> Result<u16, DateError> {
    checked_year(js_sys::Date::new_0().get_utc_full_year())
}

/// The current UTC year.
#[cfg(not(target_arch = "wasm32"))]
pub fn current_year() -> Result<u16, DateError> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DateError)?;
    checked_year(year_from_unix_secs(since.as_secs()))
}

/// UTC year of a Unix timestamp. Stops counting at 10000, which `checked_year` rejects.
#[cfg(not(target_arch = "wasm32"))]
fn year_from_unix_secs(secs: u64) -> u32 {
    let mut days = secs / 86_400;
    let mut year = 1970u32;
    while year < 10_000 {
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let length = if leap { 366 } else { 365 };
        if days < length {
            break;
        }
        days -= length;
        year += 1;
    }
    year
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn year_boundaries() {
        for (secs, year) in [
            (0, 1970),
            (31_535_999, 1970),
            (31_536_000, 1971),
            (1_735_689_599, 2024),
            (1_735_689_600, 2025),
            (1_798_761_599, 2026),
            (1_798_761_600, 2027),
        ] {
            assert_eq!(year_from_unix_secs(secs), year, "secs = {secs}");
        }
    }

    #[test]
    fn implausible_years_are_rejected() {
        for year in [0, 1999, 10_000, u32::MAX] {
            assert_eq!(checked_year(year), Err(DateError));
        }
        assert_eq!(checked_year(2026), Ok(2026));
    }

    #[test]
    fn system_year_is_usable() {
        assert!(current_year().is_ok_and(|year| year >= 2026));
    }
}
