//! AES Key Wrap with Padding (RFC 5649 / NIST SP 800-38F KWP).
//!
//! PKCS#11 `C_WrapKey` with `CKM_AES_KEY_WRAP_KWP` returns a private key as a
//! wrapped DER `PrivateKeyInfo`. EST `/serverkeygen` has to hand that key to
//! the client, so the wrap has to be undone on the host.
//!
//! rust-openssl exposes no `AES-*-WRAP-PAD` cipher, and the alternative in this
//! tree — raw `EVP_CIPHER_fetch` through `openssl-sys`, as `kipuka-dogtag`'s
//! KRA client does — means more `unsafe` around key material. RFC 5649 unwrap
//! is a short, fully specified construction over a raw AES block decrypt, so it
//! is implemented here against the safe `openssl::symm` ECB primitive and
//! checked against the NIST CAVS KWP-AD vectors.

use openssl::symm::{Cipher, Crypter, Mode};
use zeroize::Zeroizing;

use crate::error::{HsmError, HsmResult};

/// RFC 5649 §3 alternative initial value, high four bytes of A.
const AIV_PREFIX: [u8; 4] = [0xA6, 0x59, 0x59, 0xA6];

/// Decrypt one 16-byte block with AES-ECB, no padding.
fn aes_decrypt_block(kek: &[u8], block: &[u8]) -> HsmResult<[u8; 16]> {
    let cipher = match kek.len() {
        16 => Cipher::aes_128_ecb(),
        24 => Cipher::aes_192_ecb(),
        32 => Cipher::aes_256_ecb(),
        other => {
            return Err(HsmError::KeyGeneration(format!(
                "AES key-wrap KEK must be 128, 192 or 256 bits, got {}",
                other * 8
            )));
        }
    };

    let mut crypter = Crypter::new(cipher, Mode::Decrypt, kek, None)
        .map_err(|e| HsmError::KeyGeneration(format!("AES-ECB init failed: {e}")))?;
    crypter.pad(false);

    let mut out = vec![0u8; block.len() + cipher.block_size()];
    let mut count = crypter
        .update(block, &mut out)
        .map_err(|e| HsmError::KeyGeneration(format!("AES-ECB decrypt failed: {e}")))?;
    count += crypter
        .finalize(&mut out[count..])
        .map_err(|e| HsmError::KeyGeneration(format!("AES-ECB finalize failed: {e}")))?;
    out.truncate(count);

    out.try_into()
        .map_err(|_| HsmError::KeyGeneration("AES-ECB produced a short block".into()))
}

/// Unwrap a `CKM_AES_KEY_WRAP_KWP` blob (RFC 5649).
///
/// Returns the plaintext, or an error if the integrity check fails. The
/// integrity check covers the alternative initial value and the embedded
/// length, so a wrong KEK or a tampered blob is rejected rather than yielding
/// garbage key material.
pub fn aes_kwp_unwrap(kek: &[u8], wrapped: &[u8]) -> HsmResult<Zeroizing<Vec<u8>>> {
    if wrapped.len() < 16 || !wrapped.len().is_multiple_of(8) {
        return Err(HsmError::KeyGeneration(format!(
            "wrapped key length {} is not a multiple of 8 of at least 16 bytes",
            wrapped.len()
        )));
    }

    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);

    // R is the register of 64-bit blocks following A.
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks_exact(8)
        .map(|c| {
            let mut b = [0u8; 8];
            b.copy_from_slice(c);
            b
        })
        .collect();

    if n == 1 {
        // RFC 5649 §4.2: a single semiblock is one plain AES block decrypt.
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&a);
        block[8..].copy_from_slice(&r[0]);
        let plain = aes_decrypt_block(kek, &block)?;
        a.copy_from_slice(&plain[..8]);
        r[0].copy_from_slice(&plain[8..]);
    } else {
        // RFC 3394 §2.2.2 unwrap, six rounds over the register.
        for j in (0..6u64).rev() {
            for i in (1..=n).rev() {
                let t = (n as u64) * j + i as u64;
                let mut block = [0u8; 16];
                for (k, byte) in a.iter().enumerate() {
                    block[k] = byte ^ ((t >> (56 - 8 * k)) as u8);
                }
                block[8..].copy_from_slice(&r[i - 1]);
                let plain = aes_decrypt_block(kek, &block)?;
                a.copy_from_slice(&plain[..8]);
                r[i - 1].copy_from_slice(&plain[8..]);
            }
        }
    }

    // RFC 5649 §3: A is AIV_PREFIX || be32(message length in octets).
    if a[..4] != AIV_PREFIX {
        return Err(HsmError::KeyGeneration(
            "AES key-wrap integrity check failed: unexpected initial value \
             (wrong key-encryption key or corrupted blob)"
                .into(),
        ));
    }
    let declared = u32::from_be_bytes([a[4], a[5], a[6], a[7]]) as usize;

    let padded_len = n * 8;
    if declared == 0 || declared > padded_len || padded_len - declared >= 8 {
        return Err(HsmError::KeyGeneration(format!(
            "AES key-wrap integrity check failed: declared length {declared} is \
             inconsistent with {padded_len} padded octets"
        )));
    }

    let mut plaintext = Zeroizing::new(Vec::with_capacity(padded_len));
    for block in &r {
        plaintext.extend_from_slice(block);
    }

    // The padding octets must be zero (RFC 5649 §3).
    if plaintext[declared..].iter().any(|&b| b != 0) {
        return Err(HsmError::KeyGeneration(
            "AES key-wrap integrity check failed: non-zero padding".into(),
        ));
    }
    plaintext.truncate(declared);

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// NIST CAVS "SP 800-38F KWP-AD with AES-256" vectors, covering the
    /// single-semiblock path, an aligned payload and an unaligned one.
    const VECTORS: &[(&str, &str, &str)] = &[
        // PLAINTEXT LENGTH = 8 bits
        (
            "20e4ff6a88ffa9a2818b81702793d8a016722c2fa1ff445f24b9db293cb12069",
            "85011dc927b167f411b0b8e21b11d819",
            "d2",
        ),
        // PLAINTEXT LENGTH = 64 bits
        (
            "96503e950d01ee1664de77ef6c0108aea2cffcffd0cf282e58a3fb982914ff9c",
            "e5fa8bf0919d5a7163f2af43b3b549b8",
            "e731cf7c44ac7722",
        ),
        // PLAINTEXT LENGTH = 72 bits
        (
            "0e6d542f960c7e61ca190d7fd719fda157030a0a013164613a8c522b52ae685d",
            "b5cae8a82095abb3478ab167dbc0201d2f4dfc5f81bbe44e",
            "a957eb4ea02e68ba8b",
        ),
    ];

    #[test]
    fn matches_nist_kwp_ad_vectors() {
        for (kek, ciphertext, expected) in VECTORS {
            let recovered = aes_kwp_unwrap(&unhex(kek), &unhex(ciphertext))
                .unwrap_or_else(|e| panic!("vector with C={ciphertext} failed to unwrap: {e}"));
            assert_eq!(
                hex::encode(&*recovered),
                *expected,
                "plaintext mismatch for C={ciphertext}"
            );
        }
    }

    #[test]
    fn rejects_a_wrong_key_encryption_key() {
        let (_, ciphertext, _) = VECTORS[1];
        let wrong = vec![0x11u8; 32];
        assert!(
            aes_kwp_unwrap(&wrong, &unhex(ciphertext)).is_err(),
            "a wrong KEK must fail the integrity check, not return garbage"
        );
    }

    #[test]
    fn rejects_a_tampered_blob() {
        let (kek, ciphertext, _) = VECTORS[2];
        let mut blob = unhex(ciphertext);
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(
            aes_kwp_unwrap(&unhex(kek), &blob).is_err(),
            "a flipped bit must fail the integrity check"
        );
    }

    #[test]
    fn rejects_malformed_lengths() {
        let kek = vec![0u8; 32];
        assert!(aes_kwp_unwrap(&kek, &[]).is_err());
        assert!(aes_kwp_unwrap(&kek, &[0u8; 8]).is_err(), "too short");
        assert!(
            aes_kwp_unwrap(&kek, &[0u8; 20]).is_err(),
            "not a multiple of 8"
        );
    }

    #[test]
    fn rejects_an_unsupported_kek_size() {
        assert!(aes_kwp_unwrap(&[0u8; 20], &[0u8; 16]).is_err());
    }
}
