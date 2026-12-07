//! RP2350 security hardware: voltage-glitch detectors and boot security
//! status.
//!
//! The glitch detectors watch the core supply for fault-injection transients;
//! when armed, any trigger hard-resets the switched-core power domain (no
//! interrupt, no chance for compromised code to intervene). We arm them at
//! every boot from firmware and lock the configuration until the next reset;
//! production provisioning can additionally force-arm them from boot ROM via
//! `CRIT1.GLITCH_DETECTOR_ENABLE` (see `docs/PROVISIONING.md`), which makes
//! this call redundant-but-harmless.

use rp_pac::glitch_detector::vals::{Arm, Default as SensDefault};
use rp_pac::{GLITCH_DETECTOR, POWMAN};

/// Detector sensitivity, 0..=3 (higher = more sensitive). 0b10 is the
/// second-highest setting; drop to 0b01 if HIL shows spurious resets.
const SENSITIVITY: u8 = 0b10;

/// Arm the glitch detectors with our sensitivity and lock the configuration
/// (ARM/DISARM/SENSITIVITY/LOCK become read-only until reset). Returns whether
/// the detectors report armed. All these registers are Secure-access only; we
/// run as the secure executable.
pub fn arm_glitch_detectors() -> bool {
    GLITCH_DETECTOR.sensitivity().write(|w| {
        w.set_det0(SENSITIVITY);
        w.set_det1(SENSITIVITY);
        w.set_det2(SENSITIVITY);
        w.set_det3(SENSITIVITY);
        // Each field needs its inverse alongside, else the hardware falls
        // back to the OTP default.
        w.set_det0_inv(!SENSITIVITY & 0x3);
        w.set_det1_inv(!SENSITIVITY & 0x3);
        w.set_det2_inv(!SENSITIVITY & 0x3);
        w.set_det3_inv(!SENSITIVITY & 0x3);
        w.set_default(SensDefault::NO);
    });
    GLITCH_DETECTOR.arm().write(|w| w.set_arm(Arm::YES));
    let armed = GLITCH_DETECTOR.arm().read().arm() == Arm::YES;
    GLITCH_DETECTOR.lock().write(|w| w.set_lock(1));
    armed
}

/// First of the redundant `CRIT1` rows and how many copies there are
/// (`CRIT1` is "RBIT-8": `CRIT1`, `CRIT1_R1`..`CRIT1_R7` at rows 0x40..=0x47).
const CRIT1_ROW: usize = 0x40;
const CRIT1_COPIES: usize = 8;

/// Whether the bootrom enforces signed boot: `CRIT1.SECURE_BOOT_ENABLE`
/// (bit 0 of the `CRIT1` rows, burned at production stage P4).
///
/// The flag is stored in 8 redundant raw rows. The exact bootrom decode rule
/// (how many copies must be set) is not stated in the pico-sdk headers or the
/// PAC, so this is deliberately conservative: report enabled only if copy R0
/// is set AND a strict majority (at least 5 of 8) of the copies are set.
/// Provisioning burns all 8 copies, so a genuinely enabled device satisfies
/// this; a partially or oddly burned one reports `false`. A row that fails to
/// read counts as not set.
pub fn secure_boot_enabled() -> bool {
    let mut set = 0usize;
    let mut r0_set = false;
    for i in 0..CRIT1_COPIES {
        let bit = embassy_rp::otp::read_raw_word(CRIT1_ROW + i)
            .map(|w| w & 1 != 0)
            .unwrap_or(false);
        if bit {
            set += 1;
            if i == 0 {
                r0_set = true;
            }
        }
    }
    r0_set && set > CRIT1_COPIES / 2
}

/// Whether the last chip reset was caused by a glitch-detector trigger —
/// surfaced in `status` so HIL can distinguish fault-injection (or a too-hot
/// sensitivity) from normal power cycles.
pub fn last_reset_was_glitch() -> bool {
    POWMAN.chip_reset().read().had_glitch_detect()
}
