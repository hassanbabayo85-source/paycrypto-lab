//! CRYPTO_SPEC.md section 5.4 reference stage values and section 9 golden vectors 1-3.
//! Every stage is asserted, not just the final CVV.

use paycrypto_lab::crypto_core::{
    CryptoError, Cvk, CvvTrace, Expiry, Pan16, ServiceCode, compute_cvv, decimalize, luhn_valid,
};

const TEST_CVK: &str = "0123456789ABCDEFFEDCBA9876543210";
const EXPIRY: &str = "2812";

/// Parse the inputs and compute. Returns `Result` so this helper stays free of `expect`;
/// the `#[test]` functions unwrap it.
fn run(pan: &str, svc: &str) -> Result<(Pan16, CvvTrace), CryptoError> {
    let pan = Pan16::parse(pan)?;
    let expiry = Expiry::parse(EXPIRY)?;
    let svc = ServiceCode::parse(svc)?;
    let cvk = Cvk::parse(TEST_CVK)?;
    let trace = compute_cvv(&pan, &expiry, &svc, &cvk)?;
    Ok((pan, trace))
}

// ---- golden vector 1: 4242..., service code 000 -> CVV2 947 ----

#[test]
fn vector_1_pan_4242_cvv2_947_every_stage() {
    let (pan, t) = run("4242424242424242", "000").expect("valid vector inputs");
    assert!(luhn_valid(&pan));
    assert_eq!(t.data_block_hex, "42424242424242422812000000000000");
    assert_eq!(hex::encode_upper(t.block1), "4242424242424242");
    assert_eq!(hex::encode_upper(t.block2), "2812000000000000");
    assert_eq!(hex::encode_upper(t.step1), "2572AF1B044D1C79");
    assert_eq!(hex::encode_upper(t.step2), "0D60AF1B044D1C79");
    assert_eq!(hex::encode_upper(t.step3), "B9FB4F711F1B6560");
    assert_eq!(t.step3_hex, "B9FB4F711F1B6560");
    assert_eq!(t.decimal_digits, "9471116560");
    assert_eq!(t.mapped_letters, "151551");
    assert_eq!(t.decimalized, "9471116560151551");
    assert_eq!(t.cvv, "947");
}

// ---- golden vector 2: 5555...4444, service code 000 -> CVV2 398 ----

#[test]
fn vector_2_pan_5555_cvv2_398_every_stage() {
    let (pan, t) = run("5555555555554444", "000").expect("valid vector inputs");
    assert!(luhn_valid(&pan));
    assert_eq!(t.data_block_hex, "55555555555544442812000000000000");
    assert_eq!(hex::encode_upper(t.block1), "5555555555554444");
    assert_eq!(hex::encode_upper(t.block2), "2812000000000000");
    assert_eq!(hex::encode_upper(t.step1), "C9F6AB867EBDA5DD");
    assert_eq!(hex::encode_upper(t.step2), "E1E4AB867EBDA5DD");
    assert_eq!(hex::encode_upper(t.step3), "F39865E70E6E372C");
    assert_eq!(t.step3_hex, "F39865E70E6E372C");
    assert_eq!(t.decimal_digits, "39865706372");
    assert_eq!(t.mapped_letters, "54442");
    assert_eq!(t.decimalized, "3986570637254442");
    assert_eq!(t.cvv, "398");
}

// ---- golden vector 3: service code 101 (CVV1) regression values ----

#[test]
fn vector_3_service_code_101_cvv1() {
    let (_, t) = run("4242424242424242", "101").expect("valid vector inputs");
    assert_eq!(t.data_block_hex, "42424242424242422812101000000000");
    assert_eq!(t.step3_hex, "87F514DA8CD669BC");
    assert_eq!(t.cvv, "875");

    let (_, t) = run("5555555555554444", "101").expect("valid vector inputs");
    assert_eq!(t.data_block_hex, "55555555555544442812101000000000");
    assert_eq!(t.step3_hex, "20C406680DA1088A");
    assert_eq!(t.cvv, "204");
}

// ---- structural properties of the trace ----

#[test]
fn trace_is_consistent_and_deterministic() {
    let (_, a) = run("4242424242424242", "000").expect("valid vector inputs");
    let (_, b) = run("4242424242424242", "000").expect("valid vector inputs");
    assert_eq!(a, b);
    assert_eq!(a.data_block_hex.len(), 32);
    assert_eq!(a.step3_hex.len(), 16);
    assert_eq!(a.decimalized.len(), 16);
    assert_eq!(
        a.decimal_digits.len() + a.mapped_letters.len(),
        16,
        "every hex character lands in exactly one of the two strings"
    );
    assert!(a.decimalized.starts_with(&a.cvv));
    assert!(a.decimalized.chars().all(|c| c.is_ascii_digit()));
    // step2 really is step1 XOR block2.
    for i in 0..8 {
        assert_eq!(a.step2[i], a.step1[i] ^ a.block2[i]);
    }
}

#[test]
fn luhn_invalid_pan_still_computes() {
    // Decision D1: compute_cvv does not check Luhn; the Avalanche Lab depends on it.
    let (pan, t) = run("4242424242424243", "000").expect("valid vector inputs");
    assert!(!luhn_valid(&pan));
    assert_eq!(t.cvv.len(), 3);
    assert_eq!(t.data_block_hex, "42424242424242432812000000000000");
}

#[test]
fn different_service_codes_give_different_blocks() {
    let (_, cvv2) = run("4242424242424242", "000").expect("valid vector inputs");
    let (_, cvv1) = run("4242424242424242", "101").expect("valid vector inputs");
    assert_ne!(cvv2.step3, cvv1.step3);
}

// ---- decimalisation edge cases (Step 4 in isolation) ----

#[test]
fn decimalize_matches_the_spec_example() {
    let d = decimalize(&[0xB9, 0xFB, 0x4F, 0x71, 0x1F, 0x1B, 0x65, 0x60]);
    assert_eq!(d.step3_hex, "B9FB4F711F1B6560");
    assert_eq!(d.decimal_digits, "9471116560");
    assert_eq!(d.mapped_letters, "151551");
    assert_eq!(d.decimalized, "9471116560151551");
    assert_eq!(d.cvv, "947");
}

#[test]
fn decimalize_digits_only_has_no_mapped_letters() {
    let d = decimalize(&[0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45]);
    assert_eq!(d.decimal_digits, "0123456789012345");
    assert_eq!(d.mapped_letters, "");
    assert_eq!(d.decimalized, "0123456789012345");
    assert_eq!(d.cvv, "012");
}

#[test]
fn decimalize_letters_only_maps_a_to_f_onto_0_to_5() {
    let d = decimalize(&[0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD]);
    assert_eq!(d.decimal_digits, "");
    assert_eq!(d.mapped_letters, "0123450123450123");
    assert_eq!(d.decimalized, "0123450123450123");
    assert_eq!(d.cvv, "012");
}

#[test]
fn decimalize_is_always_sixteen_digits() {
    for seed in 0..256u32 {
        let bytes: [u8; 8] = core::array::from_fn(|i| {
            let mixed = seed.wrapping_mul(2_654_435_761).rotate_left(i as u32 * 4);
            (mixed >> 8) as u8
        });
        let d = decimalize(&bytes);
        assert_eq!(d.decimalized.len(), 16);
        assert!(d.decimalized.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(d.cvv.len(), 3);
    }
}
