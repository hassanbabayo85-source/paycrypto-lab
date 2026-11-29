//! `compute_cvv`: the 3DES CVV algorithm with every stage exposed (CRYPTO_SPEC.md
//! sections 4 and 5). The validated input types live in `types.rs`.

use alloc::string::String;

use cipher::{Block, BlockCipherEncrypt, KeyInit};
use des::{Des, TdesEde2};

use crate::crypto_core::decimalize::{Decimalization, decimalize};
use crate::crypto_core::error::CryptoError;
use crate::crypto_core::types::{Cvk, Expiry, Pan16, ServiceCode};

/// Every stage of one CVV computation, so the UI and tests can assert each one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvvTrace {
    /// `PAN(16) || EXPIRY(4) || SERVICE(3) || "0" x 9`, 32 hex characters.
    pub data_block_hex: String,
    /// Bytes 0..8 of the data block.
    pub block1: [u8; 8],
    /// Bytes 8..16 of the data block.
    pub block2: [u8; 8],
    /// `DES_Encrypt(block1, CVK_A)`.
    pub step1: [u8; 8],
    /// `step1 XOR block2`.
    pub step2: [u8; 8],
    /// `3DES_EDE2_Encrypt(step2, CVK_A || CVK_B)`.
    pub step3: [u8; 8],
    /// Uppercase hex of `step3`, 16 characters.
    pub step3_hex: String,
    /// Characters `0-9` of `step3_hex`, in order.
    pub decimal_digits: String,
    /// Letters `A-F` of `step3_hex` mapped to `0-5`, in order.
    pub mapped_letters: String,
    /// `decimal_digits || mapped_letters`, 16 digits.
    pub decimalized: String,
    /// First 3 digits of `decimalized`.
    pub cvv: String,
}

/// Number of trailing `0` pad characters in the data block.
const PAD_ZEROS: &str = "000000000";

/// Decode a string of hex digits into 16 bytes. Digits-only input decodes identically
/// to the BCD-style packing (section 5.1). The data block is built from validated types,
/// so every character is a hex digit.
fn decode_block(hex_text: &str) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    for (position, c) in hex_text.chars().enumerate() {
        let nibble = c
            .to_digit(16)
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or_default();
        if let Some(byte) = bytes.get_mut(position >> 1) {
            *byte = if position & 1 == 0 {
                nibble << 4
            } else {
                *byte | nibble
            };
        }
    }
    bytes
}

fn xor8(a: &[u8; 8], b: &[u8; 8]) -> [u8; 8] {
    core::array::from_fn(|i| {
        a.get(i).copied().unwrap_or_default() ^ b.get(i).copied().unwrap_or_default()
    })
}

/// Single DES, ECB, one block.
fn des_encrypt(key: &[u8; 8], block: &[u8; 8]) -> Result<[u8; 8], CryptoError> {
    let cipher = Des::new_from_slice(key).map_err(|_| CryptoError::CipherInit)?;
    let mut b = Block::<Des>::from(*block);
    cipher.encrypt_block(&mut b);
    Ok(b.into())
}

/// Two-key 3DES (EDE2), ECB, one block: `E_K1(D_K2(E_K1(x)))`.
fn tdes_ede2_encrypt(key: &[u8; 16], block: &[u8; 8]) -> Result<[u8; 8], CryptoError> {
    let cipher = TdesEde2::new_from_slice(key).map_err(|_| CryptoError::CipherInit)?;
    let mut b = Block::<TdesEde2>::from(*block);
    cipher.encrypt_block(&mut b);
    Ok(b.into())
}

/// Compute a CVV and return every intermediate stage.
///
/// Total over validated inputs. A PAN that fails the Luhn check is accepted on purpose
/// (decision D1): the Avalanche Lab mutates PAN digits and must still compute.
pub fn compute_cvv(
    pan: &Pan16,
    expiry: &Expiry,
    svc: &ServiceCode,
    cvk: &Cvk,
) -> Result<CvvTrace, CryptoError> {
    let mut data_block_hex = String::with_capacity(32);
    data_block_hex.push_str(pan.as_str());
    data_block_hex.push_str(expiry.as_str());
    data_block_hex.push_str(svc.as_str());
    data_block_hex.push_str(PAD_ZEROS);

    let bytes = decode_block(&data_block_hex);
    let block1: [u8; 8] = core::array::from_fn(|i| bytes.get(i).copied().unwrap_or_default());
    let block2: [u8; 8] = core::array::from_fn(|i| bytes.get(i + 8).copied().unwrap_or_default());

    let step1 = des_encrypt(&cvk.cvk_a(), &block1)?;
    let step2 = xor8(&step1, &block2);
    let step3 = tdes_ede2_encrypt(&cvk.to_bytes(), &step2)?;

    let Decimalization {
        step3_hex,
        decimal_digits,
        mapped_letters,
        decimalized,
        cvv,
    } = decimalize(&step3);

    Ok(CvvTrace {
        data_block_hex,
        block1,
        block2,
        step1,
        step2,
        step3,
        step3_hex,
        decimal_digits,
        mapped_letters,
        decimalized,
        cvv,
    })
}
