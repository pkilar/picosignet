//! Key-wrapping: derive a key-encryption key (KEK) and AEAD-wrap the CA
//! secret for storage. Both KEKs are bound to the per-device secret locked in
//! on-die OTP ([`crate::hal::FlashStore::device_secret`]), so a dump of the
//! external QSPI flash alone can never unwrap the CA key.
//!
//! - **Production**: `KEK = HKDF-SHA256(salt = OTP secret,
//!   ikm = Argon2id(PIN, salt16, params), info = "usbhsm-prod-kek-v2")`. The
//!   memory-hard pass keeps each *online* guess slow; keying the extract step
//!   with the on-die secret means an *offline* brute-force needs the OTP
//!   secret too — i.e. defeating the chip, not just reading the flash. PIN
//!   correctness *is* AEAD tag verification — there is no separate check value
//!   that would give a faster oracle.
//! - **Dev**: `KEK = HKDF-SHA256(OTP secret, info = "usbhsm-dev-kek-v2")`.
//!   At rest this is as strong as the OTP secret; possession of a *running*
//!   device still equals signing, which is dev mode's point (no PIN).
//!
//! The AEAD is ChaCha20-Poly1305 with AAD binding the wrap type and public key,
//! so a blob cannot be presented under a different wrap type or paired with a
//! different public key.

use alloc::vec;
use alloc::vec::Vec;
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::storage::{Argon2Params, KeyAlg, KeyBlob, WrapType};

/// Errors from wrapping/unwrapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapError {
    /// Argon2 failed (bad parameters for the available memory).
    Kdf,
    /// AEAD tag did not verify (wrong PIN, tampered blob, or wrong wrap type).
    Auth,
}

/// Derive the dev-mode KEK from the per-device OTP secret.
pub fn dev_kek(device_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, device_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    // info domain-separates this from any other use of the device secret.
    hk.expand(b"usbhsm-dev-kek-v2", out.as_mut_slice())
        .expect("32 is a valid HKDF-SHA256 output length");
    out
}

/// Derive the production KEK: Argon2id over the PIN, then an HKDF extract
/// keyed by the per-device OTP secret. Cost parameters come from the device
/// config so they are fixed at init time.
pub fn pin_kek(
    pin: &[u8],
    salt: &[u8; 16],
    params: &Argon2Params,
    device_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, WrapError> {
    use argon2::{Algorithm, Argon2, Block, Params, Version};
    let p = Params::new(
        params.m_cost,
        params.t_cost,
        params.parallelism as u32,
        Some(32),
    )
    .map_err(|_| WrapError::Kdf)?;
    // Allocate the Argon2 working memory here rather than letting
    // `hash_password_into` do it: that one frees the blocks (m_cost KiB of
    // PIN-derived state) without wiping them. These are wiped on drop.
    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(vec![Block::default(); p.block_count()]);
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into_with_memory(pin, salt, stretched.as_mut_slice(), blocks.as_mut_slice())
        .map_err(|_| WrapError::Kdf)?;
    let hk = Hkdf::<Sha256>::new(Some(device_secret), stretched.as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"usbhsm-prod-kek-v2", out.as_mut_slice())
        .expect("32 is a valid HKDF-SHA256 output length");
    Ok(out)
}

/// AAD that binds a wrapped blob to its algorithm, wrap type and public key:
/// the record's first byte followed by the public key. For an Ed25519 record
/// this is the same 33 bytes earlier firmware used, so existing blobs unwrap.
fn aad(blob: &KeyBlob) -> Vec<u8> {
    let mut a = Vec::with_capacity(1 + blob.pubkey.len());
    a.push(blob.record_tag());
    a.extend_from_slice(&blob.pubkey);
    a
}

/// Wrap a CA `secret` of algorithm `alg` under `kek`, producing a [`KeyBlob`].
/// `nonce` must be unique per (key, message) — the caller supplies a fresh
/// random nonce from the DRBG. `salt` is the Argon2 salt that derived `kek`; it
/// is stored in the blob so the secret and its salt persist as one atomic
/// record. The dev KEK takes no salt, so for dev wraps the caller passes random
/// filler that nothing reads.
///
/// # Panics
/// If `secret` or `pubkey` is not the length `alg` requires: a caller bug that
/// must not produce a record no firmware could parse.
pub fn wrap_secret(
    kek: &[u8; 32],
    alg: KeyAlg,
    wrap_type: WrapType,
    secret: &[u8],
    pubkey: &[u8],
    salt: &[u8; 16],
    nonce: &[u8; 12],
) -> KeyBlob {
    assert_eq!(secret.len(), alg.secret_len(), "CA secret length");
    assert_eq!(pubkey.len(), alg.public_len(), "CA public key length");
    let mut blob = KeyBlob {
        alg,
        wrap_type,
        aead_nonce: *nonce,
        pubkey: pubkey.to_vec(),
        ciphertext: secret.to_vec(),
        tag: [0; 16],
        salt: *salt,
    };
    let cipher = ChaCha20Poly1305::new(kek.into());
    let tag = cipher
        .encrypt_inout_detached(
            nonce.into(),
            &aad(&blob),
            blob.ciphertext.as_mut_slice().into(),
        )
        .expect("chacha20poly1305 encryption is infallible for in-RAM buffers");
    blob.tag = tag.into();
    blob
}

/// Unwrap the secret in `blob` using `kek`; it is `blob.alg.secret_len()`
/// bytes. Returns [`WrapError::Auth`] if the tag does not verify — i.e. the
/// wrong PIN, a tampered blob, or a wrong algorithm or wrap type.
pub fn unwrap_secret(kek: &[u8; 32], blob: &KeyBlob) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    let cipher = ChaCha20Poly1305::new(kek.into());
    let mut buf = Zeroizing::new(blob.ciphertext.clone());
    cipher
        .decrypt_inout_detached(
            (&blob.aead_nonce).into(),
            &aad(blob),
            buf.as_mut_slice().into(),
            (&blob.tag).into(),
        )
        .map_err(|_| WrapError::Auth)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [0x5A; 32];

    /// An Ed25519 (32-byte seed) wrap, the shape these tests were written for.
    fn wrap_seed(
        kek: &[u8; 32],
        seed: &[u8; 32],
        pubkey: &[u8; 32],
        wrap_type: WrapType,
        salt: &[u8; 16],
        nonce: &[u8; 12],
    ) -> KeyBlob {
        wrap_secret(kek, KeyAlg::Ed25519, wrap_type, seed, pubkey, salt, nonce)
    }

    fn unwrap_seed(kek: &[u8; 32], blob: &KeyBlob) -> Result<Zeroizing<Vec<u8>>, WrapError> {
        unwrap_secret(kek, blob)
    }

    #[test]
    fn ed25519_aad_keeps_the_v2_layout() {
        // Existing Ed25519 records were authenticated over `wrap_type || pubkey`
        // with wrap types 3 (dev) and 4 (prod); the new tag byte must match.
        let dev = wrap_seed(
            &[1; 32],
            &[2; 32],
            &[3; 32],
            WrapType::DevKek,
            &[0; 16],
            &[0; 12],
        );
        let prod = wrap_seed(
            &[1; 32],
            &[2; 32],
            &[3; 32],
            WrapType::PinKek,
            &[0; 16],
            &[0; 12],
        );
        let mut want = vec![3u8];
        want.extend_from_slice(&[3; 32]);
        assert_eq!(aad(&dev), want);
        want[0] = 4;
        assert_eq!(aad(&prod), want);
    }

    #[test]
    fn p384_roundtrip_and_algorithm_binding() {
        let kek = dev_kek(&[0xA5; 32]);
        let secret = [0x11u8; 48];
        let pubkey = [0x04u8; 97];
        let blob = wrap_secret(
            &kek,
            KeyAlg::P384,
            WrapType::PinKek,
            &secret,
            &pubkey,
            &[6; 16],
            &[7; 12],
        );
        assert_eq!(*unwrap_secret(&kek, &blob).unwrap(), secret);
        // The same bytes presented as the dev wrap fail: the tag byte is in
        // the AAD.
        let mut dev = blob.clone();
        dev.wrap_type = WrapType::DevKek;
        assert_eq!(unwrap_secret(&kek, &dev), Err(WrapError::Auth));
        // So does a different public key.
        let mut other = blob;
        other.pubkey[1] ^= 1;
        assert_eq!(unwrap_secret(&kek, &other), Err(WrapError::Auth));
    }

    #[test]
    #[should_panic(expected = "CA secret length")]
    fn wrap_secret_refuses_a_mismatched_secret() {
        wrap_secret(
            &[0; 32],
            KeyAlg::P384,
            WrapType::DevKek,
            &[0; 32],
            &[0; 97],
            &[0; 16],
            &[0; 12],
        );
    }

    fn params() -> Argon2Params {
        Argon2Params {
            m_cost: 32,
            t_cost: 2,
            parallelism: 1,
        }
    }

    /// Deriving with caller-owned (wiped) Argon2 memory must give exactly the
    /// KEK `hash_password_into` gave, or existing devices could not unlock.
    #[test]
    fn pin_kek_matches_the_argon2_reference() {
        use argon2::{Algorithm, Argon2, Params, Version};
        let p = params();
        let salt = [0x33u8; 16];
        let reference = {
            let argon = Argon2::new(
                Algorithm::Argon2id,
                Version::V0x13,
                Params::new(p.m_cost, p.t_cost, p.parallelism as u32, Some(32)).unwrap(),
            );
            let mut stretched = [0u8; 32];
            argon
                .hash_password_into(b"hunter2", &salt, &mut stretched)
                .unwrap();
            let hk = Hkdf::<Sha256>::new(Some(&SECRET), &stretched);
            let mut out = [0u8; 32];
            hk.expand(b"usbhsm-prod-kek-v2", &mut out).unwrap();
            out
        };
        let kek = pin_kek(b"hunter2", &salt, &p, &SECRET).unwrap();
        assert_eq!(*kek, reference);
    }

    #[test]
    fn dev_wrap_roundtrip() {
        let kek = dev_kek(&SECRET);
        let seed = [9u8; 32];
        let pubkey = [7u8; 32];
        let blob = wrap_seed(
            &kek,
            &seed,
            &pubkey,
            WrapType::DevKek,
            &[0u8; 16],
            &[0u8; 12],
        );
        let got = unwrap_seed(&kek, &blob).unwrap();
        assert_eq!(*got, seed);
    }

    #[test]
    fn pin_wrap_roundtrip() {
        let kek = pin_kek(b"correct horse", &[0xAB; 16], &params(), &SECRET).unwrap();
        let seed = [5u8; 32];
        let pubkey = [3u8; 32];
        let blob = wrap_seed(
            &kek,
            &seed,
            &pubkey,
            WrapType::PinKek,
            &[0u8; 16],
            &[1u8; 12],
        );
        let got = unwrap_seed(&kek, &blob).unwrap();
        assert_eq!(*got, seed);
    }

    #[test]
    fn wrong_pin_fails_auth() {
        let salt = [0x11; 16];
        let kek = pin_kek(b"right-pin", &salt, &params(), &SECRET).unwrap();
        let blob = wrap_seed(
            &kek,
            &[5u8; 32],
            &[3u8; 32],
            WrapType::PinKek,
            &[0u8; 16],
            &[1u8; 12],
        );
        let wrong = pin_kek(b"wrong-pin", &salt, &params(), &SECRET).unwrap();
        assert_eq!(unwrap_seed(&wrong, &blob), Err(WrapError::Auth));
    }

    #[test]
    fn wrong_device_secret_fails_auth() {
        // The OTP binding: correct PIN + flash dump on a different chip (or
        // off-chip) must not unwrap.
        let salt = [0x11; 16];
        let kek = pin_kek(b"right-pin", &salt, &params(), &SECRET).unwrap();
        let blob = wrap_seed(
            &kek,
            &[5u8; 32],
            &[3u8; 32],
            WrapType::PinKek,
            &[0u8; 16],
            &[1u8; 12],
        );
        let other = pin_kek(b"right-pin", &salt, &params(), &[0xA5; 32]).unwrap();
        assert_eq!(unwrap_seed(&other, &blob), Err(WrapError::Auth));

        let dev = dev_kek(&SECRET);
        let dev_blob = wrap_seed(
            &dev,
            &[5u8; 32],
            &[3u8; 32],
            WrapType::DevKek,
            &[0u8; 16],
            &[1u8; 12],
        );
        let dev_other = dev_kek(&[0xA5; 32]);
        assert_eq!(unwrap_seed(&dev_other, &dev_blob), Err(WrapError::Auth));
    }

    #[test]
    fn tampered_ciphertext_fails_auth() {
        let kek = dev_kek(&SECRET);
        let mut blob = wrap_seed(
            &kek,
            &[5u8; 32],
            &[3u8; 32],
            WrapType::DevKek,
            &[0u8; 16],
            &[1u8; 12],
        );
        blob.ciphertext[0] ^= 0x01;
        assert_eq!(unwrap_seed(&kek, &blob), Err(WrapError::Auth));
    }

    #[test]
    fn swapped_wrap_type_fails_auth() {
        // AAD binds the wrap type; changing it must break authentication.
        let kek = dev_kek(&SECRET);
        let mut blob = wrap_seed(
            &kek,
            &[5u8; 32],
            &[3u8; 32],
            WrapType::DevKek,
            &[0u8; 16],
            &[1u8; 12],
        );
        blob.wrap_type = WrapType::PinKek;
        assert_eq!(unwrap_seed(&kek, &blob), Err(WrapError::Auth));
    }
}
