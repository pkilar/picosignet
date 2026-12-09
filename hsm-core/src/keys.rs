//! The on-device CA key: ECDSA over NIST P-384 with SHA-384
//! (`ecdsa-sha2-nistp384`).
//!
//! The 48-byte private scalar is generated on the device from the conditioned
//! DRBG and never leaves it in the clear: at rest it is AEAD-wrapped
//! ([`crate::wrap`]) and stored in flash; in use it lives only as a
//! [`p384::ecdsa::SigningKey`] in RAM, zeroized on drop (lock/disconnect).
//! Only the public key is exportable.
//!
//! Earlier firmware used an Ed25519 CA key. NSA's December 2026 advisory
//! "Immediate Actions to Push Toward Post-Quantum" flags EdDSA and every curve
//! other than P-384 and P-521, and names P-384 (or RSA-3072) as the base for
//! roots of trust; see `docs/THREAT_MODEL.md`. An Ed25519 key record is still
//! read so an upgraded device can unlock and rotate, but it never signs.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use p384::ecdsa::signature::{RandomizedSigner, Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, Rng, TryCryptoRng};
use zeroize::Zeroizing;

use crate::sshwire::{b64_encode, put_mpint, put_string};

/// The SSH key type of the CA key, and of the signatures it makes.
pub const KEY_TYPE: &str = "ecdsa-sha2-nistp384";
/// The SSH curve identifier inside an `ecdsa-sha2-nistp384` public key.
const CURVE_ID: &[u8] = b"nistp384";
/// Length of the private scalar.
pub const SECRET_LEN: usize = 48;
/// Length of an uncompressed SEC1 point, `0x04 || X || Y`.
pub const PUBLIC_LEN: usize = 97;

/// The CA public key, an uncompressed SEC1 P-384 point.
pub type CaPublicKey = [u8; PUBLIC_LEN];

/// An in-RAM CA signing key. The underlying `SigningKey` zeroizes its secret
/// scalar on drop.
pub struct CaKey {
    signing: SigningKey,
}

impl CaKey {
    /// Reconstruct the CA key from its 48-byte big-endian scalar (e.g. after
    /// unwrapping the stored blob). `None` if the length is wrong or the value
    /// is zero or not below the group order. The caller zeroizes `secret`.
    pub fn from_secret(secret: &[u8]) -> Option<Self> {
        let bytes: &p384::FieldBytes = secret.try_into().ok()?;
        let signing = SigningKey::from_bytes(bytes).ok()?;
        Some(CaKey { signing })
    }

    /// Generate a fresh CA key from the DRBG, returning the scalar (so the
    /// caller can wrap and persist it) alongside the live key. The scalar is
    /// held in a `Zeroizing` buffer. A 48-byte draw is outside `[1, n)` with
    /// probability about 2^-190, so a few redraws are only for a DRBG that has
    /// gone badly wrong, and `None` reports one.
    pub fn generate<R: Rng + CryptoRng>(
        rng: &mut R,
    ) -> Option<(Zeroizing<[u8; SECRET_LEN]>, Self)> {
        for _ in 0..4 {
            let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
            rng.fill_bytes(secret.as_mut_slice());
            if let Some(key) = CaKey::from_secret(secret.as_slice()) {
                return Some((secret, key));
            }
        }
        None
    }

    /// The public key as an uncompressed SEC1 point.
    pub fn public_bytes(&self) -> CaPublicKey {
        let point = self.signing.verifying_key().to_sec1_point(false);
        let mut out = [0u8; PUBLIC_LEN];
        out.copy_from_slice(point.as_bytes());
        out
    }

    /// The SSH signature blob for `msg`, `string("ecdsa-sha2-nistp384") ||
    /// string(mpint(r) || mpint(s))`, released only if the signature verifies
    /// under `expected_pub`, the CA public key recorded when the key was
    /// generated.
    ///
    /// Signing is hedged: the nonce is RFC 6979's deterministic one with 48
    /// bytes of DRBG output mixed in (RFC 6979 §3.6). A weak DRBG therefore
    /// still gives a sound nonce, and signing the same message twice uses two
    /// nonces, which defeats fault attacks that compare a correct and a
    /// faulted signature of one message. A fault can still produce a wrong
    /// signature from which the key follows once it is published; verifying
    /// against the stored public key, not the one cached in the signing key,
    /// catches that, and `None` withholds the signature.
    pub fn signature_blob_checked<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
        expected_pub: &CaPublicKey,
    ) -> Option<Vec<u8>> {
        let sig: Signature = self.signing.try_sign_with_rng(rng, msg).ok()?;
        VerifyingKey::from_sec1_bytes(expected_pub)
            .ok()?
            .verify(msg, &sig)
            .ok()?;
        Some(ssh_signature_blob(&sig))
    }

    /// Deterministic RFC 6979 signature (`r || s`), for the known-answer test
    /// only: certificates are signed with [`CaKey::signature_blob_checked`].
    pub(crate) fn sign_rfc6979(&self, msg: &[u8]) -> [u8; 96] {
        let sig: Signature = self.signing.sign(msg);
        sig.to_bytes().into()
    }
}

/// Verify a raw `r || s` P-384/SHA-384 signature over `msg` under `pubkey`.
pub(crate) fn verify_raw(pubkey: &CaPublicKey, msg: &[u8], sig: &[u8; 96]) -> bool {
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(pubkey),
        Signature::from_slice(sig),
    ) else {
        return false;
    };
    vk.verify(msg, &sig).is_ok()
}

fn ssh_signature_blob(sig: &Signature) -> Vec<u8> {
    let (r, s) = sig.split_bytes();
    let mut inner = Vec::with_capacity(2 * (4 + 1 + SECRET_LEN));
    put_mpint(&mut inner, &r);
    put_mpint(&mut inner, &s);
    let mut out = Vec::with_capacity(4 + KEY_TYPE.len() + 4 + inner.len());
    put_string(&mut out, KEY_TYPE.as_bytes());
    put_string(&mut out, &inner);
    out
}

/// The SSH public-key blob: `string("ecdsa-sha2-nistp384") ||
/// string("nistp384") || string(Q)`. This is the `signature key` field of
/// issued certificates.
pub fn public_blob(pubkey: &CaPublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + KEY_TYPE.len() + 4 + CURVE_ID.len() + 4 + PUBLIC_LEN);
    put_string(&mut out, KEY_TYPE.as_bytes());
    put_string(&mut out, CURVE_ID);
    put_string(&mut out, pubkey);
    out
}

/// The CA public key as an `authorized_keys` / `TrustedUserCAKeys` line:
/// `ecdsa-sha2-nistp384 <base64-blob> <comment>`. Works without a live
/// [`CaKey`], so `getPublicKey` answers while the device is locked (the public
/// key is stored in the clear).
pub fn authorized_line(pubkey: &CaPublicKey, comment: &str) -> String {
    let blob = b64_encode(&public_blob(pubkey));
    if comment.is_empty() {
        format!("{KEY_TYPE} {blob}")
    } else {
        format!("{KEY_TYPE} {blob} {comment}")
    }
}

/// Split an SSH `ecdsa-sha2-nistp384` signature blob into `r || s`, asserting
/// along the way that both integers are canonical mpints, as OpenSSH requires.
#[cfg(test)]
pub(crate) fn parse_signature_blob(blob: &[u8]) -> [u8; 96] {
    use crate::sshwire::Reader;
    let mut r = Reader::new(blob);
    assert_eq!(r.read_string().unwrap(), KEY_TYPE.as_bytes());
    let inner = r.read_string().unwrap();
    assert!(r.is_empty());
    let mut ir = Reader::new(inner);
    let mut out = [0u8; 96];
    for half in out.as_chunks_mut::<SECRET_LEN>().0 {
        let m = ir.read_string().unwrap();
        // Canonical mpint: nonzero here, never negative, and no leading zero
        // byte unless the next byte's top bit needs it.
        assert!(!m.is_empty() && m[0] & 0x80 == 0, "mpint sign");
        assert!(
            m[0] != 0 || m.len() > 1 && m[1] & 0x80 != 0,
            "mpint padding"
        );
        let m = if m[0] == 0 { &m[1..] } else { m };
        assert!(m.len() <= SECRET_LEN);
        half[SECRET_LEN - m.len()..].copy_from_slice(m);
    }
    assert!(ir.is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sshwire::Reader;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn key(byte: u8) -> CaKey {
        CaKey::from_secret(&[byte; SECRET_LEN]).unwrap()
    }

    #[test]
    fn from_secret_rejects_bad_scalars() {
        assert!(CaKey::from_secret(&[0u8; SECRET_LEN]).is_none(), "zero");
        assert!(
            CaKey::from_secret(&[0xFFu8; SECRET_LEN]).is_none(),
            "above n"
        );
        assert!(CaKey::from_secret(&[7u8; 32]).is_none(), "wrong length");
        assert!(CaKey::from_secret(&[7u8; SECRET_LEN]).is_some());
    }

    #[test]
    fn deterministic_pubkey_from_secret() {
        let a = key(7).public_bytes();
        assert_eq!(a, key(7).public_bytes());
        assert_eq!(a[0], 0x04, "uncompressed SEC1 point");
        assert_ne!(a, key(8).public_bytes());
    }

    #[test]
    fn generate_is_random_and_roundtrips() {
        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        let (secret_a, ka) = CaKey::generate(&mut rng).unwrap();
        let (secret_b, _kb) = CaKey::generate(&mut rng).unwrap();
        assert_ne!(*secret_a, *secret_b);
        let again = CaKey::from_secret(secret_a.as_slice()).unwrap();
        assert_eq!(again.public_bytes(), ka.public_bytes());
    }

    #[test]
    fn signature_blob_verifies_and_is_hedged() {
        let ca = key(3);
        let pubkey = ca.public_bytes();
        let mut rng = ChaCha20Rng::from_seed([2u8; 32]);
        let msg = b"hello certificate";
        let a = ca.signature_blob_checked(&mut rng, msg, &pubkey).unwrap();
        let b = ca.signature_blob_checked(&mut rng, msg, &pubkey).unwrap();
        assert_ne!(a, b, "fresh randomness per signature");
        assert!(verify_raw(&pubkey, msg, &parse_signature_blob(&a)));
        assert!(verify_raw(&pubkey, msg, &parse_signature_blob(&b)));
        assert!(!verify_raw(
            &pubkey,
            b"other message",
            &parse_signature_blob(&a)
        ));
    }

    #[test]
    fn signature_withheld_when_it_does_not_verify_under_the_stored_key() {
        let ca = key(3);
        let other = key(4).public_bytes();
        let mut rng = ChaCha20Rng::from_seed([2u8; 32]);
        assert!(ca.signature_blob_checked(&mut rng, b"m", &other).is_none());
        let mut corrupt = ca.public_bytes();
        corrupt[96] ^= 1;
        assert!(ca
            .signature_blob_checked(&mut rng, b"m", &corrupt)
            .is_none());
    }

    #[test]
    fn public_blob_and_authorized_line() {
        let pubkey = key(5).public_bytes();
        let blob = public_blob(&pubkey);
        let mut r = Reader::new(&blob);
        assert_eq!(r.read_string().unwrap(), KEY_TYPE.as_bytes());
        assert_eq!(r.read_string().unwrap(), b"nistp384");
        assert_eq!(r.read_string().unwrap(), pubkey.as_slice());
        assert!(r.is_empty());
        let line = authorized_line(&pubkey, "picosignet-ca");
        assert_eq!(
            line,
            format!("{KEY_TYPE} {} picosignet-ca", b64_encode(&blob))
        );
        assert_eq!(
            authorized_line(&pubkey, ""),
            format!("{KEY_TYPE} {}", b64_encode(&blob))
        );
    }
}
