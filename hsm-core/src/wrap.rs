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
//! The AEAD is ChaCha20-Poly1305 with AAD binding the wrap type, public key and
//! record generation, so a blob cannot be presented under a different wrap type,
//! paired with a different public key, or moved into a version 2 record.
//!
//! The key that authenticates the records themselves ([`record_mac_key`]) is
//! derived here too, under its own label.

use alloc::vec::Vec;
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::storage::{Argon2Params, KeyAlg, KeyBlob, Stored, WrapType};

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

/// Derive the key that authenticates flash records
/// ([`crate::storage::RecordKey`]) from the per-device OTP secret.
pub fn record_mac_key(device_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, device_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"picosignet-record-mac-v3", out.as_mut_slice())
        .expect("32 is a valid HKDF-SHA256 output length");
    out
}

/// The Argon2 parameters for `params`. Work factors outside
/// [`Argon2Params::usable`] are refused here, before any memory is taken or
/// any pass is run.
fn kdf_params(params: &Argon2Params) -> Result<argon2::Params, WrapError> {
    if !params.usable() {
        return Err(WrapError::Kdf);
    }
    argon2::Params::new(
        params.m_cost,
        params.t_cost,
        params.parallelism as u32,
        Some(32),
    )
    .map_err(|_| WrapError::Kdf)
}

/// Whether [`pin_kek`] can run with `params` right now: the work factors are
/// usable and the heap has the working memory. The PIN commands ask before they
/// count an attempt, so that none is spent on a PIN the device then cannot
/// check. Nothing is kept: the caller allocates nothing in between.
pub fn kdf_can_run(params: &Argon2Params) -> bool {
    kdf_params(params).is_ok_and(|p| {
        Vec::<argon2::Block>::new()
            .try_reserve_exact(p.block_count())
            .is_ok()
    })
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
    use argon2::{Algorithm, Argon2, Block, Version};
    let p = kdf_params(params)?;
    // Allocate the Argon2 working memory here rather than letting
    // `hash_password_into` do it: that one frees the blocks (m_cost KiB of
    // PIN-derived state) without wiping them. These are wiped on drop. The
    // reservation is one that can fail: a short heap is an error to report,
    // not a reason to reset.
    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(p.block_count())
        .map_err(|_| WrapError::Kdf)?;
    blocks.resize(p.block_count(), Block::default());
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

/// Starts the AAD of a blob held in a version 3 record. A version 2 AAD starts
/// with the type byte (3 to 6), so neither opens as the other.
const AAD_V3: &[u8] = b"picosignet-key-v3";

/// AAD that binds a wrapped blob to its record generation, algorithm, wrap type
/// and public key.
fn aad(blob: &KeyBlob) -> Vec<u8> {
    let mut a = Vec::with_capacity(AAD_V3.len() + 1 + blob.pubkey.len());
    a.extend_from_slice(AAD_V3);
    a.push(blob.record_tag());
    a.extend_from_slice(&blob.pubkey);
    a
}

/// The AAD of a blob in a version 2 record: the record's first byte followed by
/// the public key, as earlier firmware wrapped it.
fn aad_v2(blob: &KeyBlob) -> Vec<u8> {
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
    wrap_with(aad, kek, alg, wrap_type, secret, pubkey, salt, nonce)
}

/// [`wrap_secret`] as earlier firmware did it, for a version 2 record.
#[cfg(test)]
pub(crate) fn wrap_secret_v2(
    kek: &[u8; 32],
    alg: KeyAlg,
    wrap_type: WrapType,
    secret: &[u8],
    pubkey: &[u8],
    salt: &[u8; 16],
    nonce: &[u8; 12],
) -> KeyBlob {
    wrap_with(aad_v2, kek, alg, wrap_type, secret, pubkey, salt, nonce)
}

#[allow(clippy::too_many_arguments)]
fn wrap_with(
    associated: fn(&KeyBlob) -> Vec<u8>,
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
            &associated(&blob),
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
    open(kek, blob, &aad(blob))
}

/// [`unwrap_secret`] for a blob as read from flash, under the AAD of the record
/// generation that held it.
pub fn unwrap_stored(
    kek: &[u8; 32],
    record: &Stored<KeyBlob>,
) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    match record {
        Stored::Authentic(blob) => open(kek, blob, &aad(blob)),
        Stored::Legacy(blob) => open(kek, blob, &aad_v2(blob)),
    }
}

fn open(
    kek: &[u8; 32],
    blob: &KeyBlob,
    associated: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    let cipher = ChaCha20Poly1305::new(kek.into());
    let mut buf = Zeroizing::new(blob.ciphertext.clone());
    cipher
        .decrypt_inout_detached(
            (&blob.aead_nonce).into(),
            associated,
            buf.as_mut_slice().into(),
            (&blob.tag).into(),
        )
        .map_err(|_| WrapError::Auth)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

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
        assert_eq!(aad_v2(&dev), want);
        want[0] = 4;
        assert_eq!(aad_v2(&prod), want);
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

    // Without the check the first case asks for 4 TiB and the fifth never
    // returns.
    #[test]
    fn work_factors_no_firmware_writes_are_refused_before_any_work() {
        for (m_cost, t_cost, parallelism) in [
            (u32::MAX, 1, 1),
            (Argon2Params::MAX_M_COST + 1, 1, 1),
            (0, 1, 1),
            (32, 0, 1),
            (32, u32::MAX, 1),
            (32, 1, 0),
            (32, 1, 4),
        ] {
            let params = Argon2Params {
                m_cost,
                t_cost,
                parallelism,
            };
            assert!(!kdf_can_run(&params), "{params:?}");
            let kek = pin_kek(b"a pin", &[0; 16], &params, &[0; 32]);
            assert_eq!(kek.err(), Some(WrapError::Kdf), "{params:?}");
        }
        assert!(kdf_can_run(&params()));
        assert!(pin_kek(b"a pin", &[0; 16], &params(), &[0; 32]).is_ok());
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

    // Breaks if the AAD stops covering the public key or the type byte, or the
    // nonce or tag stops being checked.
    #[test]
    fn changing_any_authenticated_byte_of_a_record_makes_unwrap_fail() {
        let kek = dev_kek(&SECRET);
        for wrap_type in [WrapType::DevKek, WrapType::PinKek] {
            let bytes = wrap_secret(
                &kek,
                KeyAlg::P384,
                wrap_type,
                &[0x11; 48],
                &[0x04; 97],
                &[6; 16],
                &[7; 12],
            )
            .to_bytes();
            // The trailing 16 bytes are the Argon2 salt: not authenticated,
            // since a changed salt changes the KEK instead.
            for at in 0..bytes.len() - 16 {
                for bit in [0x01u8, 0x80] {
                    let mut forged = bytes.clone();
                    forged[at] ^= bit;
                    if let Some(blob) = KeyBlob::from_bytes(&forged) {
                        assert_eq!(
                            unwrap_secret(&kek, &blob),
                            Err(WrapError::Auth),
                            "{wrap_type:?} byte {at}"
                        );
                    }
                }
            }
            // The other type byte of the same length parses and must not open.
            let mut swapped = bytes.clone();
            swapped[0] ^= 5 ^ 6;
            let blob = KeyBlob::from_bytes(&swapped).unwrap();
            assert_ne!(blob.wrap_type, wrap_type);
            assert_eq!(unwrap_secret(&kek, &blob), Err(WrapError::Auth));
        }
    }
}
