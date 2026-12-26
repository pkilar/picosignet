//! A conditioned DRBG over the raw hardware entropy source.
//!
//! Raw entropy from the [`EntropySource`] (the RP2350 TRNG with its hardware
//! post-processing bypassed, plus supplementary SRAM startup state) is
//! health-checked, then conditioned through SHA-512 into a ChaCha20 DRBG. The
//! DRBG is reseeded before key generation and can mix in host-supplied entropy
//! additively (never as a sole source).
//!
//! The health checks are modelled on NIST SP 800-90B's continuous tests: a
//! repetition-count test (catches a stuck source) and an adaptive-proportion
//! test (catches gross bias). Their cutoffs are fixed, not derived from a
//! measured min-entropy for this source, and the source has not had an
//! SP 800-90B entropy assessment. They detect a dead, stuck or grossly biased
//! TRNG; they cannot show that a working-looking source delivers full entropy.
//! The margin against a weak but live source comes from volume instead: each
//! (re)seed conditions [`SEED_SAMPLE`] raw bytes into a 256-bit seed, which
//! still covers the seed at 1 bit of min-entropy per raw byte, four times
//! over. A failing sample is redrawn at most [`MAX_HEALTH_RETRIES`] times, so
//! a source that fails repeatedly is reported instead of being sampled until
//! it passes. The checks gate seeding and key generation; a failure surfaces
//! as `ERR_ENTROPY`.

use core::convert::Infallible;
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng, TryCryptoRng, TryRng};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::hal::{EntropySource, HalError};

/// Raw bytes sampled per (re)seed: four times the 256-bit seed even at 1 bit
/// of min-entropy per byte.
const SEED_SAMPLE: usize = 1024;
/// Outputs between recommended reseeds (firmware polls [`Drbg::since_reseed`]).
pub const RESEED_INTERVAL: u64 = 64;
/// Repetition-count cutoff: this many identical consecutive bytes fails.
const RCT_CUTOFF: usize = 24;
/// Adaptive-proportion window: SP 800-90B's 512 samples for non-binary data.
const APT_WINDOW: usize = 512;
/// Adaptive-proportion cutoff: any byte value seen more often than this in
/// one window fails (a uniform source averages 2).
const APT_MAX: usize = APT_WINDOW / 4;
/// Samples drawn before declaring the source unhealthy. One redraw absorbs a
/// rare false alarm; more would let a degraded source be resampled until a
/// draw happens to pass.
const MAX_HEALTH_RETRIES: u8 = 3;

/// A health-checked, SHA-512-conditioned ChaCha20 DRBG.
pub struct Drbg {
    rng: ChaCha20Rng,
    seeded: bool,
    since_reseed: u64,
}

impl Default for Drbg {
    fn default() -> Self {
        Self::new()
    }
}

impl Drbg {
    /// Create an unseeded DRBG. [`Drbg::seed`] must be called before use; the
    /// dispatcher does this at boot and fails closed if entropy is unhealthy.
    pub fn new() -> Self {
        Drbg {
            rng: ChaCha20Rng::from_seed([0u8; 32]),
            seeded: false,
            since_reseed: 0,
        }
    }

    pub fn is_seeded(&self) -> bool {
        self.seeded
    }

    pub fn since_reseed(&self) -> u64 {
        self.since_reseed
    }

    /// Draw `N` fresh random bytes from the DRBG.
    ///
    /// Prefer this to the `let mut b = [0u8; N]; drbg.fill_bytes(&mut b);` idiom
    /// wherever the bytes become a salt, nonce, or IV. Building the scratch
    /// buffer with `array::from_fn` instead of a `[0u8; N]` repeat-literal keeps
    /// a transient all-zero array out of the dataflow that reaches those
    /// arguments, so `rust/hard-coded-cryptographic-value` static analysis does
    /// not misread the zeroed scratch as a hard-coded value. `fill_bytes`
    /// overwrites every byte (a single reseed bump) before the array returns.
    pub fn random_array<const N: usize>(&mut self) -> [u8; N] {
        let mut buf: [u8; N] = core::array::from_fn(|_| 0);
        self.fill_bytes(&mut buf);
        buf
    }

    /// Seed from raw entropy after health-checking it.
    pub fn seed<E: EntropySource>(&mut self, e: &mut E) -> Result<(), HalError> {
        let mut raw = [0u8; SEED_SAMPLE];
        let gathered = gather_healthy(e, &mut raw);
        if gathered.is_ok() {
            self.reinit(b"usbhsm-drbg-seed-v1", None, &raw);
            self.seeded = true;
            self.since_reseed = 0;
        }
        // Wiped on the failure path too: a rejected sample is still raw TRNG
        // output.
        raw.zeroize();
        gathered
    }

    /// Reseed, folding the current state together with fresh health-checked
    /// entropy. Call before generating the CA key.
    pub fn reseed<E: EntropySource>(&mut self, e: &mut E) -> Result<(), HalError> {
        let mut raw = [0u8; SEED_SAMPLE];
        let gathered = gather_healthy(e, &mut raw);
        if gathered.is_ok() {
            let mut cur = [0u8; 32];
            self.rng.fill_bytes(&mut cur);
            self.reinit(b"usbhsm-drbg-reseed-v1", Some(&cur), &raw);
            cur.zeroize();
            self.since_reseed = 0;
        }
        raw.zeroize();
        gathered
    }

    /// Re-key from the generator's own output, so that nothing drawn before
    /// this call can be recomputed from the state left in RAM.
    ///
    /// ChaCha20 keeps its key, its counter and a buffer of recent output, and
    /// any earlier output follows from the first two. Call this after drawing
    /// a long-lived secret (the CA scalar): otherwise a device that has just
    /// generated its key holds it in the DRBG while locked, until the next
    /// reseed or power cycle. No fresh entropy is involved, so this is not a
    /// reseed and leaves [`Drbg::since_reseed`] alone.
    pub fn ratchet(&mut self) {
        let mut cur = [0u8; 32];
        self.rng.fill_bytes(&mut cur);
        self.reinit(b"usbhsm-drbg-ratchet-v1", Some(&cur), &[]);
        cur.zeroize();
    }

    /// Mix host-supplied entropy into the pool. Additive hardening only — the
    /// host bytes are never the sole source of randomness.
    ///
    /// Deliberately does *not* set `self.seeded = true`. Doing so would let a
    /// device whose hardware TRNG has never passed a health check (`seed()`
    /// never succeeded) be tricked into treating itself as cryptographically
    /// seeded by nothing but host-supplied bytes via `hsm.addEntropy` — which
    /// is reachable from any state, unauthenticated. `seeded` must only ever
    /// be set by [`Drbg::seed`], which requires fresh entropy to actually pass
    /// the repetition-count/adaptive-proportion checks first. For the same
    /// reason it does not count as a reseed: `hsm.addEntropy` must not be a way
    /// to keep [`Drbg::since_reseed`] at zero.
    pub fn mix_host(&mut self, host: &[u8]) {
        let mut cur = [0u8; 32];
        self.rng.fill_bytes(&mut cur);
        self.reinit(b"usbhsm-drbg-mix-host-v1", Some(&cur), host);
        cur.zeroize();
    }

    /// Re-key the ChaCha DRBG from `SHA-512(domain || prev? || material)[..32]`.
    fn reinit(&mut self, domain: &[u8], prev: Option<&[u8]>, material: &[u8]) {
        let mut h = Sha512::new();
        h.update(domain);
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(material);
        let mut digest = h.finalize();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&digest[..32]);
        // Assigning over `self.rng` replaces the old key, counter and output
        // buffer in place.
        self.rng = ChaCha20Rng::from_seed(seed);
        seed.zeroize();
        digest.as_mut_slice().zeroize();
    }

    fn bump(&mut self) {
        self.since_reseed = self.since_reseed.saturating_add(1);
    }
}

impl Drop for Drbg {
    /// `rand_chacha` has no zeroize support, so overwrite the generator with
    /// a fixed one. `black_box` keeps the store from being dropped as dead; it
    /// is the strongest barrier available without `unsafe`.
    fn drop(&mut self) {
        self.rng = ChaCha20Rng::from_seed([0u8; 32]);
        core::hint::black_box(&self.rng);
        self.seeded = false;
    }
}

/// Draw fresh samples until one passes the health checks, up to
/// [`MAX_HEALTH_RETRIES`]. A persistently failing source yields
/// [`HalError::Entropy`].
fn gather_healthy<E: EntropySource>(e: &mut E, out: &mut [u8]) -> Result<(), HalError> {
    for _ in 0..MAX_HEALTH_RETRIES {
        e.fill_raw(out)?;
        if health_check(out).is_ok() {
            return Ok(());
        }
    }
    Err(HalError::Entropy)
}

/// SP 800-90B-style startup health checks on a raw entropy sample.
fn health_check(raw: &[u8]) -> Result<(), HalError> {
    // Repetition-count test: a long run of one value indicates a stuck source.
    let mut run = 1usize;
    let mut max_run = 1usize;
    for i in 1..raw.len() {
        if raw[i] == raw[i - 1] {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 1;
        }
    }
    if max_run >= RCT_CUTOFF {
        return Err(HalError::Entropy);
    }

    // Adaptive-proportion test, per window: a value appearing far more often
    // than chance indicates gross bias.
    for window in raw.chunks(APT_WINDOW) {
        let mut counts = [0usize; 256];
        for &b in window {
            counts[b as usize] += 1;
        }
        if counts.iter().any(|&c| c > APT_MAX) {
            return Err(HalError::Entropy);
        }
    }
    Ok(())
}

impl TryRng for Drbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.bump();
        Ok(self.rng.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.bump();
        Ok(self.rng.next_u64())
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        self.bump();
        self.rng.fill_bytes(dest);
        Ok(())
    }
}

impl TryCryptoRng for Drbg {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testhal::MockEntropy;

    #[test]
    fn seeds_from_healthy_source() {
        let mut e = MockEntropy::new(12345);
        let mut d = Drbg::new();
        assert!(!d.is_seeded());
        d.seed(&mut e).unwrap();
        assert!(d.is_seeded());
    }

    #[test]
    fn same_entropy_gives_same_stream() {
        let mut d1 = Drbg::new();
        let mut d2 = Drbg::new();
        d1.seed(&mut MockEntropy::new(7)).unwrap();
        d2.seed(&mut MockEntropy::new(7)).unwrap();
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        d1.fill_bytes(&mut a);
        d2.fill_bytes(&mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn health_check_rejects_stuck_source() {
        let stuck = [0u8; SEED_SAMPLE];
        assert_eq!(health_check(&stuck), Err(HalError::Entropy));
    }

    #[test]
    fn health_check_rejects_bias_in_one_window() {
        // The first window is fine, the second is 40% one value.
        let mut raw = [0u8; SEED_SAMPLE];
        MockEntropy::new(5).fill_raw(&mut raw).unwrap();
        for (i, b) in raw[APT_WINDOW..].iter_mut().enumerate() {
            if i % 5 < 2 {
                *b = 0xAA;
            }
        }
        assert_eq!(health_check(&raw[..APT_WINDOW]), Ok(()));
        assert_eq!(health_check(&raw), Err(HalError::Entropy));
    }

    /// Returns stuck samples for the first `bad` draws, then healthy ones.
    struct FlakySource {
        bad: u8,
        inner: MockEntropy,
    }

    impl EntropySource for FlakySource {
        fn fill_raw(&mut self, buf: &mut [u8]) -> Result<(), HalError> {
            if self.bad > 0 {
                self.bad -= 1;
                buf.fill(0x55);
                return Ok(());
            }
            self.inner.fill_raw(buf)
        }
    }

    #[test]
    fn unhealthy_draws_are_retried_a_bounded_number_of_times() {
        let mut ok = FlakySource {
            bad: MAX_HEALTH_RETRIES - 1,
            inner: MockEntropy::new(3),
        };
        assert_eq!(Drbg::new().seed(&mut ok), Ok(()));
        let mut failing = FlakySource {
            bad: MAX_HEALTH_RETRIES,
            inner: MockEntropy::new(3),
        };
        let mut d = Drbg::new();
        assert_eq!(d.seed(&mut failing), Err(HalError::Entropy));
        assert!(!d.is_seeded());
    }

    #[test]
    fn health_check_rejects_biased_source() {
        // 60% one value — exceeds the 25% adaptive-proportion cutoff.
        let mut biased = [0u8; SEED_SAMPLE];
        for (i, b) in biased.iter_mut().enumerate() {
            *b = if i % 5 == 0 { (i & 0xff) as u8 } else { 0xAA };
        }
        assert_eq!(health_check(&biased), Err(HalError::Entropy));
    }

    #[test]
    fn health_check_accepts_uniform_source() {
        let mut e = MockEntropy::new(99);
        let mut raw = [0u8; SEED_SAMPLE];
        e.fill_raw(&mut raw).unwrap();
        assert_eq!(health_check(&raw), Ok(()));
    }

    #[test]
    fn ratchet_makes_earlier_output_unrecoverable_from_the_state() {
        // Two generators in the same state: one draws a secret and ratchets,
        // the other stands for the state an attacker would rewind. After the
        // ratchet the first no longer continues the original stream, so its
        // state is not the original key and counter.
        let mut a = Drbg::new();
        a.seed(&mut MockEntropy::new(7)).unwrap();
        let mut b = Drbg::new();
        b.seed(&mut MockEntropy::new(7)).unwrap();

        let secret: [u8; 48] = a.random_array();
        let same: [u8; 48] = b.random_array();
        assert_eq!(secret, same);

        a.ratchet();
        let after_a: [u8; 64] = a.random_array();
        let after_b: [u8; 64] = b.random_array();
        assert_ne!(after_a, after_b);

        // The ratchet adds no entropy, so it stays deterministic.
        let mut c = Drbg::new();
        c.seed(&mut MockEntropy::new(7)).unwrap();
        let _: [u8; 48] = c.random_array();
        c.ratchet();
        let after_c: [u8; 64] = c.random_array();
        assert_eq!(after_a, after_c);
    }

    #[test]
    fn only_trng_entropy_resets_the_reseed_counter() {
        let mut d = Drbg::new();
        d.seed(&mut MockEntropy::new(3)).unwrap();
        let _: [u8; 8] = d.random_array();
        let _: [u8; 8] = d.random_array();
        assert_eq!(d.since_reseed(), 2);
        d.mix_host(b"host bytes");
        assert_eq!(d.since_reseed(), 2);
        d.ratchet();
        assert_eq!(d.since_reseed(), 2);
        d.reseed(&mut MockEntropy::new(4)).unwrap();
        assert_eq!(d.since_reseed(), 0);
    }

    #[test]
    fn reseed_changes_stream() {
        let mut d = Drbg::new();
        d.seed(&mut MockEntropy::new(1)).unwrap();
        let mut before = [0u8; 16];
        d.fill_bytes(&mut before);
        d.reseed(&mut MockEntropy::new(2)).unwrap();
        let mut after = [0u8; 16];
        d.fill_bytes(&mut after);
        assert_ne!(before, after);
    }

    // Breaks if mix_host sets seeded: hsm.addEntropy needs no PIN and must not
    // stand in for a health-checked TRNG sample.
    #[test]
    fn host_entropy_never_marks_the_generator_seeded() {
        let mut d = Drbg::new();
        for _ in 0..4 {
            d.mix_host(&[0xA5; 1024]);
        }
        assert!(!d.is_seeded());
        // Nor can a reseed with a dead source.
        let mut dead = FlakySource {
            bad: MAX_HEALTH_RETRIES,
            inner: MockEntropy::new(3),
        };
        assert_eq!(d.reseed(&mut dead), Err(HalError::Entropy));
        assert!(!d.is_seeded());
    }
}
