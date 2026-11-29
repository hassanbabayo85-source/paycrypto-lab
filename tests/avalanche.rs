//! Milestone 5: Hamming distance, DES parity helpers and the Avalanche report
//! (CRYPTO_SPEC.md section 6 and test matrix items 4, 5 and 12).

use paycrypto_lab::crypto_core::{
    AvalancheReport, CryptoError, Cvk, Expiry, Mutation, Pan16, ServiceCode, avalanche_report,
    flip_cvk_bit, flip_pan_bit, hamming_bits, is_des_parity_bit, set_cvk_hex_digit, set_pan_digit,
};

const TEST_CVK: &str = "0123456789ABCDEFFEDCBA9876543210";

struct Inputs {
    pan: Pan16,
    expiry: Expiry,
    svc: ServiceCode,
    cvk: Cvk,
}

fn inputs() -> Result<Inputs, CryptoError> {
    Ok(Inputs {
        pan: Pan16::parse("4242424242424242")?,
        expiry: Expiry::parse("2812")?,
        svc: ServiceCode::parse("000")?,
        cvk: Cvk::parse(TEST_CVK)?,
    })
}

fn report(i: &Inputs, mutation: Mutation) -> Result<AvalancheReport, CryptoError> {
    avalanche_report(&i.pan, &i.expiry, &i.svc, &i.cvk, &mutation)
}

// --- Vector 4: CVK bit 126 (spec 6.4) ---

#[test]
fn vector_4_cvk_bit_126_changes_step3_and_cvv() -> Result<(), CryptoError> {
    let i = inputs()?;
    let r = report(&i, Mutation::CvkBit { index: 126 })?;
    assert_eq!(r.original.step3_hex, "B9FB4F711F1B6560");
    assert_eq!(r.mutated.step3_hex, "FA3B3DAB43296CDF");
    assert_ne!(r.step3_original, r.step3_mutated);
    assert_eq!(r.hamming_bits, 30);
    assert_eq!(r.cvv_original, "947");
    assert_eq!(r.cvv_mutated, "334");
    assert!(r.cvv_changed);
    assert!(!r.mutation_was_parity_bit);
    assert_eq!(
        flip_cvk_bit(&i.cvk, 126)?.to_hex(),
        "0123456789ABCDEFFEDCBA9876543212"
    );
    Ok(())
}

#[test]
fn hex_digit_substitution_matches_bit_126() -> Result<(), CryptoError> {
    let i = inputs()?;
    let by_bit = report(&i, Mutation::CvkBit { index: 126 })?;
    let by_digit = report(
        &i,
        Mutation::CvkHexDigit {
            position: 31,
            digit: '2',
        },
    )?;
    assert_eq!(by_bit, by_digit);
    Ok(())
}

// --- Vector 5: parity invariance (spec 5.3, 6.4) ---

#[test]
fn vector_5_cvk_bit_127_is_a_parity_bit_with_no_effect() -> Result<(), CryptoError> {
    let i = inputs()?;
    let r = report(&i, Mutation::CvkBit { index: 127 })?;
    assert_eq!(r.step3_original, r.step3_mutated);
    assert_eq!(r.mutated.step3_hex, "B9FB4F711F1B6560");
    assert_eq!(r.xor, [0u8; 8]);
    assert_eq!(r.hamming_bits, 0);
    assert_eq!(r.cvv_mutated, "947");
    assert!(!r.cvv_changed);
    assert!(r.mutation_was_parity_bit);
    assert_eq!(
        flip_cvk_bit(&i.cvk, 127)?.to_hex(),
        "0123456789ABCDEFFEDCBA9876543211"
    );
    Ok(())
}

#[test]
fn all_sixteen_parity_bits_have_no_effect() -> Result<(), CryptoError> {
    let i = inputs()?;
    let mut count = 0usize;
    for index in (7..128).step_by(8) {
        assert!(is_des_parity_bit(index));
        let r = report(&i, Mutation::CvkBit { index })?;
        assert_eq!(r.hamming_bits, 0, "parity bit {index}");
        assert_eq!(r.cvv_mutated, "947", "parity bit {index}");
        assert!(r.mutation_was_parity_bit, "parity bit {index}");
        count += 1;
    }
    assert_eq!(count, 16);
    Ok(())
}

#[test]
fn parity_helper_selects_exactly_sixteen_indices() {
    assert_eq!((0..128).filter(|&i| is_des_parity_bit(i)).count(), 16);
    assert!(is_des_parity_bit(7));
    assert!(is_des_parity_bit(127));
    assert!(!is_des_parity_bit(0));
    assert!(!is_des_parity_bit(126));
}

#[test]
fn non_parity_bits_are_never_reported_as_parity() -> Result<(), CryptoError> {
    let i = inputs()?;
    for index in (0..128).filter(|&n| !is_des_parity_bit(n)) {
        let r = report(&i, Mutation::CvkBit { index })?;
        assert!(!r.mutation_was_parity_bit, "bit {index}");
        assert!(r.hamming_bits <= 64, "bit {index}");
    }
    Ok(())
}

// --- PAN mutation vector (spec 6.4, [P] only) ---

#[test]
fn pan_last_digit_2_to_3_vector() -> Result<(), CryptoError> {
    let i = inputs()?;
    let by_digit = report(
        &i,
        Mutation::PanDigit {
            position: 15,
            digit: 3,
        },
    )?;
    assert_eq!(by_digit.mutated.step3_hex, "FFFEBE48BC3E4F6C");
    assert_eq!(by_digit.cvv_mutated, "483");
    assert_eq!(by_digit.hamming_bits, 26);
    assert!(by_digit.cvv_changed);
    assert!(!by_digit.mutation_was_parity_bit);
    assert_eq!(
        by_digit.original.data_block_hex,
        "42424242424242422812000000000000"
    );
    assert_eq!(
        by_digit.mutated.data_block_hex,
        "42424242424242432812000000000000"
    );

    let by_bit = report(
        &i,
        Mutation::PanBit {
            position: 15,
            bit: 0,
        },
    )?;
    assert_eq!(by_digit, by_bit);
    Ok(())
}

// --- Property 12: Hamming distance ---

#[test]
fn hamming_properties() {
    let x = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let y = [0xFE, 0x00, 0x45, 0x10, 0x89, 0x55, 0xCD, 0x01];
    let not_x = x.map(|b| !b);
    assert_eq!(hamming_bits(&x, &x), 0);
    assert_eq!(hamming_bits(&x, &y), hamming_bits(&y, &x));
    assert_eq!(hamming_bits(&x, &not_x), 64);
    assert_eq!(hamming_bits(&[0u8; 8], &[0xFFu8; 8]), 64);
    assert_eq!(hamming_bits(&[0u8; 8], &[0x01, 0, 0, 0, 0, 0, 0, 0]), 1);
}

#[test]
fn report_fields_are_internally_consistent() -> Result<(), CryptoError> {
    let i = inputs()?;
    let r = report(&i, Mutation::CvkBit { index: 126 })?;
    let popcount: u32 = r.xor.iter().map(|b| b.count_ones()).sum();
    assert_eq!(r.hamming_bits, popcount);
    assert_eq!(r.step3_original, r.original.step3);
    assert_eq!(r.step3_mutated, r.mutated.step3);
    for (k, (a, b)) in r
        .step3_original
        .iter()
        .zip(r.step3_mutated.iter())
        .enumerate()
    {
        assert_eq!(r.xor.get(k).copied(), Some(a ^ b), "byte {k}");
    }
    Ok(())
}

// --- Mutation error paths ---

#[test]
fn flip_cvk_bit_out_of_range() -> Result<(), CryptoError> {
    let i = inputs()?;
    assert_eq!(
        flip_cvk_bit(&i.cvk, 128).err(),
        Some(CryptoError::InvalidMutation)
    );
    assert_eq!(
        flip_cvk_bit(&i.cvk, usize::MAX).err(),
        Some(CryptoError::InvalidMutation)
    );
    assert!(flip_cvk_bit(&i.cvk, 0).is_ok());
    assert!(flip_cvk_bit(&i.cvk, 127).is_ok());
    Ok(())
}

#[test]
fn set_cvk_hex_digit_errors() -> Result<(), CryptoError> {
    let i = inputs()?;
    assert_eq!(
        set_cvk_hex_digit(&i.cvk, 32, 'A').err(),
        Some(CryptoError::InvalidMutation)
    );
    assert_eq!(
        set_cvk_hex_digit(&i.cvk, 31, 'G').err(),
        Some(CryptoError::NonHexKey { position: 31 })
    );
    assert_eq!(
        set_cvk_hex_digit(&i.cvk, 31, '0').err(),
        Some(CryptoError::InvalidMutation)
    );
    assert_eq!(
        set_cvk_hex_digit(&i.cvk, 0, 'a')?.to_hex(),
        "A123456789ABCDEFFEDCBA9876543210"
    );
    Ok(())
}

#[test]
fn set_pan_digit_errors() -> Result<(), CryptoError> {
    let i = inputs()?;
    assert_eq!(
        set_pan_digit(&i.pan, 16, 1).err(),
        Some(CryptoError::InvalidMutation)
    );
    assert_eq!(
        set_pan_digit(&i.pan, 0, 10).err(),
        Some(CryptoError::InvalidMutation)
    );
    assert_eq!(
        set_pan_digit(&i.pan, 0, 4).err(),
        Some(CryptoError::InvalidMutation)
    );
    let changed = set_pan_digit(&i.pan, 0, 5)?;
    assert_eq!(changed.as_str(), "5242424242424242");
    Ok(())
}

#[test]
fn flip_pan_bit_domain_and_errors() -> Result<(), CryptoError> {
    let i = inputs()?;
    assert_eq!(
        flip_pan_bit(&i.pan, 16, 0).err(),
        Some(CryptoError::InvalidMutation)
    );
    assert_eq!(
        flip_pan_bit(&i.pan, 0, 4).err(),
        Some(CryptoError::InvalidMutation)
    );

    let nine = Pan16::parse("4242424242424249")?;
    // 9 = 1001; flipping bit 1 gives 1011 = 11, not a decimal digit.
    assert_eq!(
        flip_pan_bit(&nine, 15, 1).err(),
        Some(CryptoError::MutationOutOfDomain)
    );
    // Flipping bit 0 gives 1000 = 8, which is allowed.
    assert_eq!(flip_pan_bit(&nine, 15, 0)?.as_str(), "4242424242424248");
    Ok(())
}

#[test]
fn invalid_mutation_propagates_from_the_report() -> Result<(), CryptoError> {
    let i = inputs()?;
    assert_eq!(
        report(&i, Mutation::CvkBit { index: 128 }).err(),
        Some(CryptoError::InvalidMutation)
    );
    assert_eq!(
        report(
            &i,
            Mutation::PanDigit {
                position: 0,
                digit: 4
            }
        )
        .err(),
        Some(CryptoError::InvalidMutation)
    );
    Ok(())
}
