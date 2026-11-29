//! CRYPTO_SPEC.md section 3 worked examples and section 9 properties 10-11.

use paycrypto_lab::crypto_core::{
    CryptoError, LuhnPan, Pan16, TestBin, generate_sandbox_pan, luhn_check_digit, luhn_trace,
    luhn_valid,
};

/// Independent reference implementation (right-to-left), deliberately not sharing code
/// with the library.
fn naive_luhn_valid(s: &str) -> bool {
    let mut total = 0u32;
    for (k, ch) in s.chars().rev().enumerate() {
        let mut d = ch.to_digit(10).unwrap_or(0);
        if k % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
    }
    total.is_multiple_of(10)
}

/// Deterministic pseudo-random bytes (xorshift64); tests need no RNG dependency.
fn entropy_from_seed(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

// ---- section 3.1 worked examples ----

#[test]
fn worked_example_4242() {
    let pan = Pan16::parse("4242424242424242").expect("valid format");
    let trace = luhn_trace(&pan);
    let adjusted: Vec<u8> = trace.digits.iter().map(|d| d.after_adjust).collect();
    assert_eq!(adjusted, [8, 2, 8, 2, 8, 2, 8, 2, 8, 2, 8, 2, 8, 2, 8, 2]);
    let doubled: Vec<usize> = trace
        .digits
        .iter()
        .filter(|d| d.doubled)
        .map(|d| d.index)
        .collect();
    assert_eq!(doubled, [0, 2, 4, 6, 8, 10, 12, 14]);
    assert_eq!(trace.sum, 80);
    assert_eq!(trace.sum_mod_10, 0);
    assert!(trace.is_valid());
    assert!(luhn_valid(&pan));
}

#[test]
fn worked_example_5555() {
    let pan = Pan16::parse("5555555555554444").expect("valid format");
    let trace = luhn_trace(&pan);
    let adjusted: Vec<u8> = trace.digits.iter().map(|d| d.after_adjust).collect();
    assert_eq!(adjusted, [1, 5, 1, 5, 1, 5, 1, 5, 1, 5, 1, 5, 8, 4, 8, 4]);
    assert_eq!(trace.sum, 60);
    assert_eq!(trace.sum_mod_10, 0);
    assert!(luhn_valid(&pan));
    // A doubled 5 becomes 10, then 10 - 9 = 1.
    let first = trace.digits.first().expect("16 rows");
    assert_eq!(
        (first.digit, first.after_doubling, first.after_adjust),
        (5, 10, 1)
    );
}

#[test]
fn trace_rows_carry_positions() {
    let pan = Pan16::parse("4242424242424242").expect("valid format");
    let trace = luhn_trace(&pan);
    assert_eq!(trace.digits.len(), 16);
    let first = trace.digits.first().expect("16 rows");
    let last = trace.digits.last().expect("16 rows");
    assert_eq!((first.index, first.position_from_right), (0, 16));
    assert_eq!((last.index, last.position_from_right), (15, 1));
    assert!(!last.doubled);
}

#[test]
fn luhn_invalid_pan_is_still_a_valid_pan16() {
    let pan = Pan16::parse("4242424242424243").expect("valid format");
    let trace = luhn_trace(&pan);
    assert_eq!(trace.sum, 81);
    assert_eq!(trace.sum_mod_10, 1);
    assert!(!luhn_valid(&pan));
}

#[test]
fn odd_and_even_lengths_double_from_the_right() {
    // Even length (12): doubled rows are the even indices (the same shape as 16 digits).
    let even = LuhnPan::parse("424242424242").expect("valid format");
    let even_doubled: Vec<usize> = luhn_trace(&even)
        .digits
        .iter()
        .filter(|d| d.doubled)
        .map(|d| d.index)
        .collect();
    assert_eq!(even_doubled, [0, 2, 4, 6, 8, 10]);
    // Odd length (13): doubled rows are the odd indices.
    let odd = LuhnPan::parse("4242424242424").expect("valid format");
    let odd_doubled: Vec<usize> = luhn_trace(&odd)
        .digits
        .iter()
        .filter(|d| d.doubled)
        .map(|d| d.index)
        .collect();
    assert_eq!(odd_doubled, [1, 3, 5, 7, 9, 11]);
}

// ---- section 3.2 check digit ----

#[test]
fn check_digit_worked_example() {
    assert_eq!(luhn_check_digit("424242424242424"), Ok(2));
}

#[test]
fn check_digit_completes_a_valid_number_for_every_supported_length() {
    let base = "4242424242424242424";
    for payload_len in 11..=18 {
        let payload = &base[..payload_len];
        let check = luhn_check_digit(payload).expect("supported length");
        let full = format!("{payload}{check}");
        let pan = LuhnPan::parse(&full).expect("12 to 19 digits");
        assert!(luhn_valid(&pan), "length {}", full.len());
        assert!(naive_luhn_valid(&full), "length {}", full.len());
    }
}

#[test]
fn check_digit_errors_use_length_then_character_class() {
    let range = |actual| CryptoError::InvalidPanLength {
        min: 11,
        max: 18,
        actual,
    };
    assert_eq!(luhn_check_digit("4242424242"), Err(range(10)));
    assert_eq!(luhn_check_digit(&"4".repeat(19)), Err(range(19)));
    assert_eq!(luhn_check_digit(""), Err(range(0)));
    assert_eq!(
        luhn_check_digit("42424242424X"),
        Err(CryptoError::NonNumericPan { position: 11 })
    );
    // Wrong length and a letter: length wins.
    assert_eq!(luhn_check_digit("42X"), Err(range(3)));
    // Non-ASCII digits are rejected (full-width U+FF14).
    assert_eq!(
        luhn_check_digit("\u{ff14}24242424242"),
        Err(CryptoError::NonNumericPan { position: 0 })
    );
}

#[test]
fn every_single_digit_substitution_is_detected() {
    let original = "4242424242424242";
    for position in 0..16 {
        for replacement in b'0'..=b'9' {
            let replacement = char::from(replacement);
            let mut chars: Vec<char> = original.chars().collect();
            if chars[position] == replacement {
                continue;
            }
            chars[position] = replacement;
            let mutated: String = chars.into_iter().collect();
            let pan = Pan16::parse(&mutated).expect("valid format");
            assert!(
                !luhn_valid(&pan),
                "substituting position {position} with {replacement} went undetected"
            );
        }
    }
}

#[test]
fn library_agrees_with_the_independent_reference() {
    for seed in 0..500u64 {
        let digits: String = entropy_from_seed(seed, 16)
            .into_iter()
            .map(|b| char::from(b'0' + b % 10))
            .collect();
        let pan = Pan16::parse(&digits).expect("16 digits");
        assert_eq!(luhn_valid(&pan), naive_luhn_valid(&digits), "{digits}");
    }
}

// ---- property 10: generated sandbox PANs ----

#[test]
fn generated_pans_are_luhn_valid_and_carry_the_chosen_bin() {
    for bin in TestBin::ALL {
        for seed in 0..300u64 {
            let entropy = entropy_from_seed(seed, 64);
            let pan = generate_sandbox_pan(bin, &entropy).expect("64 bytes suffice");
            let text = pan.as_str();
            assert_eq!(text.len(), 16);
            assert!(text.starts_with(bin.as_str()), "{text} vs {}", bin.as_str());
            assert!(text.chars().all(|c| c.is_ascii_digit()));
            assert!(luhn_valid(&pan), "{text}");
            assert!(naive_luhn_valid(text), "{text}");
        }
    }
}

#[test]
fn generation_is_deterministic() {
    let entropy = entropy_from_seed(7, 64);
    let a = generate_sandbox_pan(TestBin::Bin424242, &entropy);
    let b = generate_sandbox_pan(TestBin::Bin424242, &entropy);
    assert_eq!(a, b);
}

// ---- property 11: entropy handling ----

#[test]
fn all_rejected_entropy_is_a_typed_error() {
    let all_ff = [0xFFu8; 64];
    assert_eq!(
        generate_sandbox_pan(TestBin::Bin424242, &all_ff).err(),
        Some(CryptoError::InsufficientEntropy {
            needed: 9,
            available: 0
        })
    );
    assert_eq!(
        generate_sandbox_pan(TestBin::Bin424242, &[]).err(),
        Some(CryptoError::InsufficientEntropy {
            needed: 9,
            available: 0
        })
    );
}

#[test]
fn eight_usable_bytes_is_one_short() {
    let mut entropy = vec![250u8, 255, 251];
    entropy.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(
        generate_sandbox_pan(TestBin::Bin555555, &entropy).err(),
        Some(CryptoError::InsufficientEntropy {
            needed: 9,
            available: 8
        })
    );
}

#[test]
fn exact_fit_buffer_succeeds_with_a_known_pan() {
    // Digits 0..=8 after BIN 424242: payload 424242012345678, check digit 2.
    let exact = [0u8, 1, 2, 3, 4, 5, 6, 7, 8];
    let pan = generate_sandbox_pan(TestBin::Bin424242, &exact).expect("exact fit");
    assert_eq!(pan.as_str(), "4242420123456782");
}

#[test]
fn rejected_bytes_are_skipped_and_extra_bytes_ignored() {
    let noisy = [
        250u8, 255, 0, 251, 1, 2, 252, 3, 4, 5, 253, 6, 7, 8, 9, 9, 9,
    ];
    let pan = generate_sandbox_pan(TestBin::Bin424242, &noisy).expect("enough usable bytes");
    assert_eq!(pan.as_str(), "4242420123456782");
}

#[test]
fn acceptance_boundary_is_249_accepted_250_rejected() {
    let accepted = generate_sandbox_pan(TestBin::Bin400000, &[249u8; 9]).expect("249 accepted");
    assert_eq!(accepted.as_str().get(6..15), Some("999999999"));
    assert_eq!(
        generate_sandbox_pan(TestBin::Bin400000, &[250u8; 9]).err(),
        Some(CryptoError::InsufficientEntropy {
            needed: 9,
            available: 0
        })
    );
}

#[test]
fn accepted_bytes_map_uniformly_onto_digits() {
    // 250 accepted byte values / 10 digits: each digit must receive exactly 25 of them.
    let mut counts = [0u32; 10];
    for byte in 0..=249u8 {
        let pan = generate_sandbox_pan(TestBin::Bin400000, &[byte; 9]).expect("accepted byte");
        let digit = pan
            .as_str()
            .chars()
            .nth(6)
            .and_then(|c| c.to_digit(10))
            .expect("digit") as usize;
        counts[digit] += 1;
    }
    assert_eq!(counts, [25; 10]);
}
