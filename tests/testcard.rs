//! Synthetic test card assembly. The key literal is repeated here as an independent check.

use paycrypto_lab::crypto_core::{
    CryptoError, Cvk, ServiceCode, TestBin, build_test_card, compute_cvv,
};

const TEST_CVK: &str = "0123456789ABCDEFFEDCBA9876543210";
/// With BIN 424242 these digits give the reference PAN 4242424242424242.
const REFERENCE_PAN_ENTROPY: [u8; 9] = [4, 2, 4, 2, 4, 2, 4, 2, 4];

#[test]
fn reference_vector() {
    let card = build_test_card(TestBin::Bin424242, &REFERENCE_PAN_ENTROPY, &[11, 1], 2026).unwrap();
    assert_eq!(card.pan.as_str(), "4242424242424242");
    assert_eq!(card.expiry.as_str(), "2812");
    assert_eq!(card.cvv2, "947");
    assert_eq!(card.cvv1, "875");
    assert!(card.luhn_valid);
}

#[test]
fn rejected_expiry_bytes_are_skipped() {
    let entropy = [252, 255, 11, 255, 1];
    let card = build_test_card(TestBin::Bin424242, &REFERENCE_PAN_ENTROPY, &entropy, 2026).unwrap();
    assert_eq!(card.expiry.as_str(), "2812");
}

#[test]
fn month_and_year_are_unbiased_and_in_range() {
    let mut months = [0u32; 12];
    for byte in 0..252u8 {
        let card =
            build_test_card(TestBin::Bin424242, &REFERENCE_PAN_ENTROPY, &[byte, 0], 2026).unwrap();
        months[usize::from(card.expiry.month() - 1)] += 1;
    }
    assert_eq!(months, [21; 12]);

    let mut years = [0u32; 5];
    for byte in 0..255u8 {
        let card =
            build_test_card(TestBin::Bin424242, &REFERENCE_PAN_ENTROPY, &[0, byte], 2026).unwrap();
        years[usize::from(card.expiry.year() - 27)] += 1;
    }
    assert_eq!(years, [51; 5]);
}

#[test]
fn every_test_bin_matches_compute_cvv() {
    let key = Cvk::parse(TEST_CVK).unwrap();
    for bin in TestBin::ALL {
        let card = build_test_card(bin, &[7; 9], &[3, 4], 2026).unwrap();
        assert!(card.pan.as_str().starts_with(bin.as_str()));
        assert!(card.luhn_valid);
        for (service, expected) in [("000", &card.cvv2), ("101", &card.cvv1)] {
            let service = ServiceCode::parse(service).unwrap();
            let trace = compute_cvv(&card.pan, &card.expiry, &service, &key).unwrap();
            assert_eq!(&trace.cvv, expected);
        }
    }
}

#[test]
fn year_wraps_at_the_century() {
    let card = build_test_card(TestBin::Bin424242, &REFERENCE_PAN_ENTROPY, &[0, 0], 2099).unwrap();
    assert_eq!(card.expiry.as_str(), "0001");
}

#[test]
fn too_little_entropy_is_an_error() {
    let short_pan = build_test_card(TestBin::Bin424242, &[1; 8], &[0, 0], 2026);
    assert!(matches!(
        short_pan,
        Err(CryptoError::InsufficientEntropy {
            needed: 9,
            available: 8
        })
    ));
    for (entropy, found) in [(&[255u8, 252][..], 0), (&[3u8, 255][..], 1)] {
        let result = build_test_card(TestBin::Bin424242, &REFERENCE_PAN_ENTROPY, entropy, 2026);
        assert!(matches!(
            result,
            Err(CryptoError::InsufficientEntropy { needed: 2, available }) if available == found
        ));
    }
}
