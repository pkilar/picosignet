//! `EntropySource` over the RP2350's hardware TRNG.
//!
//! The TRNG block samples a dedicated ring oscillator and returns raw 192-bit
//! entropy blocks. We run it with the hardware post-processing (von Neumann
//! balancer, autocorrelation/CRNGT tests) bypassed so `hsm-core`'s own startup
//! health checks (repetition-count + adaptive-proportion) see the *real*
//! source — a stuck or biased oscillator must fail our gates, not be papered
//! over in hardware — and the SHA-512 conditioner + ChaCha20 DRBG remain the
//! trust boundary.
//!
//! Supplementary per-boot entropy from uninitialized SRAM is exposed separately
//! via [`boot_noise`] and folded into the DRBG by the firmware *after* seeding,
//! so it can never mask a TRNG fault.

use core::mem::MaybeUninit;

use embassy_rp::peripherals::TRNG;
use embassy_rp::trng::{Config, Trng};
use embassy_time::{Duration, Instant};
use hsm_core::hal::{EntropySource, HalError};
use zeroize::Zeroize;

/// Hardware TRNG entropy source.
pub struct TrngEntropy<'d> {
    /// Held for its configuration side effects and to own the peripheral.
    _trng: Trng<'d, TRNG>,
}

impl<'d> TrngEntropy<'d> {
    /// Wrap an initialized TRNG driver.
    pub fn new(trng: Trng<'d, TRNG>) -> Self {
        Self { _trng: trng }
    }

    /// TRNG configuration: hardware tests stay bypassed (see module docs); the
    /// inter-sample period is doubled from the 25-cycle default for extra
    /// decorrelation headroom — throughput is irrelevant next to Argon2id.
    pub fn config() -> Config {
        let mut cfg = Config::default();
        cfg.sample_count = 50;
        cfg
    }
}

/// Bytes per TRNG entropy-holding-register block (192 bits).
const BLOCK_BYTES: usize = 24;

/// Upper bound for one 192-bit block. A healthy block takes well under a
/// millisecond at `sample_count = 50`; this only bounds a faulted source.
const BLOCK_TIMEOUT: Duration = Duration::from_millis(100);

impl TrngEntropy<'_> {
    /// Wait (bounded) for one valid block and copy it into `out`.
    fn read_block(out: &mut [u8; BLOCK_BYTES]) -> Result<(), HalError> {
        let regs = rp_pac::TRNG;
        let deadline = Instant::now() + BLOCK_TIMEOUT;
        loop {
            if Instant::now() >= deadline {
                return Err(HalError::Entropy);
            }
            if regs.trng_busy().read().trng_busy() {
                continue;
            }
            if regs.trng_valid().read().ehr_valid() {
                break;
            }
            // Idle but no valid block. An autocorrelation failure latches until
            // a software reset (the hardware test is bypassed here, but handle
            // it anyway); anything else is a fault.
            if regs.rng_isr().read().autocorr_err() {
                regs.trng_sw_reset().write(|w| w.set_trng_sw_reset(true));
            } else {
                return Err(HalError::Entropy);
            }
        }
        let words = [
            regs.ehr_data0().read(),
            regs.ehr_data1().read(),
            regs.ehr_data2().read(),
            regs.ehr_data3().read(),
            regs.ehr_data4().read(),
            regs.ehr_data5().read(), // last read clears the result registers
        ];
        for (chunk, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *chunk = w.to_ne_bytes();
        }
        Ok(())
    }
}

impl EntropySource for TrngEntropy<'_> {
    /// Bounded replacement for `Trng::blocking_fill_bytes`, which spins without
    /// a deadline and panics on an idle-but-invalid state. The `Trng` driver
    /// still owns configuration (bypass flags, sample count); this only runs
    /// the same start / poll / read / stop sequence with a timeout per block.
    fn fill_raw(&mut self, buf: &mut [u8]) -> Result<(), HalError> {
        if buf.is_empty() {
            return Ok(());
        }
        let regs = rp_pac::TRNG;
        regs.rnd_source_enable().write(|w| w.set_rnd_src_en(true));
        let mut block = [0u8; BLOCK_BYTES];
        let mut result = Ok(());
        for chunk in buf.chunks_mut(BLOCK_BYTES) {
            result = Self::read_block(&mut block);
            if result.is_err() {
                break;
            }
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        block.zeroize();
        regs.rnd_source_enable().write(|w| w.set_rnd_src_en(false));
        regs.rst_bits_counter()
            .write(|w| w.set_rst_bits_counter(true));
        result
    }
}

/// Size of the SRAM region harvested at boot.
const BOOT_NOISE_LEN: usize = 256;

/// Uninitialized SRAM, left untouched by the cortex-m-rt startup (it neither
/// zeroes `.uninit` nor copies it from flash), so it holds power-on bus/SRAM
/// state (zeros after the wipe in `scrub`). Used as supplementary entropy only.
#[link_section = ".uninit.boot_noise"]
static mut BOOT_NOISE: MaybeUninit<[u8; BOOT_NOISE_LEN]> = MaybeUninit::uninit();

/// Snapshot the boot SRAM noise. Reads are volatile to make the intent (harvest
/// whatever was there at power-on) explicit and avoid the optimizer assuming a
/// fixed value.
pub fn boot_noise() -> [u8; BOOT_NOISE_LEN] {
    let mut out = [0u8; BOOT_NOISE_LEN];
    let base = core::ptr::addr_of!(BOOT_NOISE) as *const u8;
    for (i, b) in out.iter_mut().enumerate() {
        // SAFETY: reading within the BOOT_NOISE static's bytes; value is
        // intentionally indeterminate (entropy harvest).
        *b = unsafe { core::ptr::read_volatile(base.add(i)) };
    }
    out
}
