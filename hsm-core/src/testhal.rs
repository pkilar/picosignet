//! In-memory HAL implementations for host tests and the simulator.
//!
//! Uses only `core` + `alloc`, so it compiles in the no_std crate (behind the
//! `std` feature for the simulator, and under `cfg(test)` for unit tests). The
//! firmware never includes it.

use zeroize::Zeroizing;

use crate::hal::{EntropySource, FlashStore, HalError, Monotonic, Region, SECTOR_LEN};

/// A RAM-backed flash with the seven HSM regions. Models NOR semantics loosely:
/// `erase` sets `0xFF`, `program` overwrites a page (the tests don't rely on
/// bit-clear-only programming except the PIN counter, which only clears bits).
pub struct MockFlash {
    time_a: [u8; SECTOR_LEN],
    time_b: [u8; SECTOR_LEN],
    config_a: [u8; SECTOR_LEN],
    config_b: [u8; SECTOR_LEN],
    key_a: [u8; SECTOR_LEN],
    key_b: [u8; SECTOR_LEN],
    pin_counter: [u8; SECTOR_LEN],
    unique_id: [u8; 8],
    device_secret: Result<[u8; 32], HalError>,
    /// When true, `erase` fails — used to test fail-closed erase/wipe paths.
    erase_fault: bool,
    /// Region whose reads fail, for fail-closed boot/storage tests.
    read_fault: Option<Region>,
    /// Region whose programs report success but change nothing, like a NOR
    /// chip whose block-protect bits cover the sector.
    silent_program_drop: Option<Region>,
    /// Reads, and erases plus programs, performed so far.
    reads: usize,
    writes: usize,
    /// Reads left to succeed before one fails.
    read_countdown: Option<usize>,
    /// Erases and programs left to succeed before one fails, and whether
    /// every later one fails as well.
    write_countdown: Option<(usize, bool)>,
    /// A lasting write fault has fired.
    write_dead: bool,
}

/// Fixed mock OTP device secret (32 bytes). Deterministic so golden and
/// differential runs stay reproducible; not persisted by `snapshot()` because
/// on hardware the secret lives in OTP, not flash.
pub const MOCK_DEVICE_SECRET: [u8; 32] = *b"usbhsm-mock-otp-secret-32bytes!!";

impl Default for MockFlash {
    fn default() -> Self {
        Self::new()
    }
}

impl MockFlash {
    pub fn new() -> Self {
        MockFlash {
            time_a: [0xFF; SECTOR_LEN],
            time_b: [0xFF; SECTOR_LEN],
            config_a: [0xFF; SECTOR_LEN],
            config_b: [0xFF; SECTOR_LEN],
            key_a: [0xFF; SECTOR_LEN],
            key_b: [0xFF; SECTOR_LEN],
            pin_counter: [0xFF; SECTOR_LEN],
            unique_id: [0x42; 8],
            device_secret: Ok(MOCK_DEVICE_SECRET),
            erase_fault: false,
            read_fault: None,
            silent_program_drop: None,
            reads: 0,
            writes: 0,
            read_countdown: None,
            write_countdown: None,
            write_dead: false,
        }
    }

    /// Test helper: the reads performed so far.
    pub fn read_ops(&self) -> usize {
        self.reads
    }

    /// Test helper: the erases and programs performed so far.
    pub fn write_ops(&self) -> usize {
        self.writes
    }

    /// Test helper: let `n` more reads succeed, then fail one.
    pub fn fail_read_after(&mut self, n: usize) {
        self.read_countdown = Some(n);
    }

    /// Test helper: let `n` more erases or programs succeed, then fail one. The
    /// failing erase changes nothing; the failing program writes only the first
    /// half of its page. With `lasting`, every later erase and program fails
    /// too and changes nothing, as after a power cut.
    pub fn fail_write_after(&mut self, n: usize, lasting: bool) {
        self.write_countdown = Some((n, lasting));
        self.write_dead = false;
    }

    /// Test helper: drop the faults set by [`Self::fail_read_after`] and
    /// [`Self::fail_write_after`].
    pub fn clear_op_faults(&mut self) {
        self.read_countdown = None;
        self.write_countdown = None;
        self.write_dead = false;
    }

    /// Count one erase or program. `Some(torn)` if it is to fail, `torn`
    /// marking the one that was under way when the fault struck.
    fn write_fault(&mut self) -> Option<bool> {
        self.writes += 1;
        if self.write_dead {
            return Some(false);
        }
        match self.write_countdown {
            Some((0, lasting)) => {
                self.write_countdown = None;
                self.write_dead = lasting;
                Some(true)
            }
            Some((n, lasting)) => {
                self.write_countdown = Some((n - 1, lasting));
                None
            }
            None => None,
        }
    }

    /// Test helper: make every `erase` fail, simulating a flash that cannot be
    /// cleared (so reset/lockout-wipe must fail closed rather than claim success).
    pub fn set_erase_fault(&mut self, on: bool) {
        self.erase_fault = on;
    }

    /// Test helper: fail reads from one logical flash region.
    pub fn set_read_fault(&mut self, region: Option<Region>) {
        self.read_fault = region;
    }

    /// Test helper: make programs to one region return `Ok` without changing
    /// it. Write-protected NOR sectors behave this way, and the ROM flash
    /// routines report no status, so only a read-back can notice.
    pub fn set_silent_program_drop(&mut self, region: Option<Region>) {
        self.silent_program_drop = region;
    }

    pub fn with_unique_id(id: [u8; 8]) -> Self {
        let mut f = Self::new();
        f.unique_id = id;
        f
    }

    /// Test helper: a flash whose device secret differs from the default.
    pub fn with_device_secret(secret: [u8; 32]) -> Self {
        let mut f = Self::new();
        f.device_secret = Ok(secret);
        f
    }

    /// Test helper: a device whose OTP secret is unprovisioned/unreadable —
    /// every KEK operation must fail closed.
    pub fn without_device_secret() -> Self {
        let mut f = Self::new();
        f.device_secret = Err(HalError::Secret);
        f
    }

    fn region(&self, r: Region) -> &[u8; SECTOR_LEN] {
        match r {
            Region::TimeA => &self.time_a,
            Region::TimeB => &self.time_b,
            Region::ConfigA => &self.config_a,
            Region::ConfigB => &self.config_b,
            Region::KeyA => &self.key_a,
            Region::KeyB => &self.key_b,
            Region::PinCounter => &self.pin_counter,
        }
    }

    fn region_mut(&mut self, r: Region) -> &mut [u8; SECTOR_LEN] {
        match r {
            Region::TimeA => &mut self.time_a,
            Region::TimeB => &mut self.time_b,
            Region::ConfigA => &mut self.config_a,
            Region::ConfigB => &mut self.config_b,
            Region::KeyA => &mut self.key_a,
            Region::KeyB => &mut self.key_b,
            Region::PinCounter => &mut self.pin_counter,
        }
    }

    /// Test helper: overwrite a single byte (simulate corruption / a tick).
    pub fn corrupt(&mut self, r: Region, off: usize, val: u8) {
        self.region_mut(r)[off] = val;
    }

    /// Test helper: read one byte.
    pub fn peek(&self, r: Region, off: usize) -> u8 {
        self.region(r)[off]
    }

    /// Serialize the whole flash image (7 sectors + unique id) for the
    /// simulator's `--state-file` persistence.
    pub fn snapshot(&self) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec::Vec::with_capacity(7 * SECTOR_LEN + 8);
        for r in [
            Region::TimeA,
            Region::TimeB,
            Region::ConfigA,
            Region::ConfigB,
            Region::KeyA,
            Region::KeyB,
            Region::PinCounter,
        ] {
            v.extend_from_slice(self.region(r));
        }
        v.extend_from_slice(&self.unique_id);
        v
    }

    /// Restore a flash image produced by [`MockFlash::snapshot`]. The legacy
    /// five-sector format is accepted with an empty time journal; other sizes
    /// fail clearly rather than being misparsed.
    pub fn restore(&mut self, data: &[u8]) -> bool {
        let legacy_len = 5 * SECTOR_LEN + 8;
        let current_len = 7 * SECTOR_LEN + 8;
        if data.len() != legacy_len && data.len() != current_len {
            return false;
        }
        self.time_a.fill(0xFF);
        self.time_b.fill(0xFF);
        let regions: &[Region] = if data.len() == current_len {
            &[
                Region::TimeA,
                Region::TimeB,
                Region::ConfigA,
                Region::ConfigB,
                Region::KeyA,
                Region::KeyB,
                Region::PinCounter,
            ]
        } else {
            &[
                Region::ConfigA,
                Region::ConfigB,
                Region::KeyA,
                Region::KeyB,
                Region::PinCounter,
            ]
        };
        for (i, r) in regions.iter().enumerate() {
            let off = i * SECTOR_LEN;
            self.region_mut(*r)
                .copy_from_slice(&data[off..off + SECTOR_LEN]);
        }
        self.unique_id.copy_from_slice(&data[data.len() - 8..]);
        true
    }
}

impl FlashStore for MockFlash {
    fn read(&mut self, region: Region, buf: &mut [u8]) -> Result<(), HalError> {
        self.reads += 1;
        let countdown = self.read_countdown;
        self.read_countdown = countdown.and_then(|n| n.checked_sub(1));
        if self.read_fault == Some(region) || countdown == Some(0) {
            return Err(HalError::Flash);
        }
        let src = self.region(region);
        if buf.len() < SECTOR_LEN {
            return Err(HalError::OutOfRange);
        }
        buf[..SECTOR_LEN].copy_from_slice(src);
        Ok(())
    }

    fn erase(&mut self, region: Region) -> Result<(), HalError> {
        if self.write_fault().is_some() || self.erase_fault {
            return Err(HalError::Flash);
        }
        self.region_mut(region).fill(0xFF);
        Ok(())
    }

    fn program(&mut self, region: Region, offset: usize, page: &[u8]) -> Result<(), HalError> {
        let fault = self.write_fault();
        if fault == Some(false) {
            return Err(HalError::Flash);
        }
        if fault.is_none() && self.silent_program_drop == Some(region) {
            return Ok(());
        }
        let sector = self.region_mut(region);
        if offset + page.len() > SECTOR_LEN {
            return Err(HalError::OutOfRange);
        }
        let page = match fault {
            Some(_) => &page[..page.len() / 2],
            None => page,
        };
        // NOR program can only clear bits (AND), matching real hardware. The
        // PIN counter relies on this; record writes erase first so it is moot.
        for (i, &b) in page.iter().enumerate() {
            sector[offset + i] &= b;
        }
        if fault.is_some() {
            return Err(HalError::Flash);
        }
        Ok(())
    }

    fn unique_id(&self) -> [u8; 8] {
        self.unique_id
    }

    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, HalError> {
        self.device_secret.map(Zeroizing::new)
    }
}

/// A deterministic xorshift entropy source. Output is uniform enough to pass the
/// DRBG health checks; seed it fixed for reproducible (golden/differential)
/// runs.
pub struct MockEntropy {
    state: u64,
}

impl MockEntropy {
    pub fn new(seed: u64) -> Self {
        MockEntropy {
            state: seed | 1, // nonzero
        }
    }

    fn next_byte(&mut self) -> u8 {
        // xorshift64*
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        (x.wrapping_mul(0x2545F4914F6CDD1D) >> 56) as u8
    }
}

impl EntropySource for MockEntropy {
    fn fill_raw(&mut self, buf: &mut [u8]) -> Result<(), HalError> {
        for b in buf.iter_mut() {
            *b = self.next_byte();
        }
        Ok(())
    }
}

/// A controllable monotonic clock. `delay_ms` advances it; tests can also step
/// it manually.
pub struct MockClock {
    micros: u64,
}

impl Default for MockClock {
    fn default() -> Self {
        MockClock::new()
    }
}

impl MockClock {
    pub fn new() -> Self {
        MockClock { micros: 0 }
    }

    /// Advance the clock by `secs` seconds (test helper).
    pub fn advance_secs(&mut self, secs: u64) {
        self.micros += secs * 1_000_000;
    }
}

impl Monotonic for MockClock {
    fn now_micros(&self) -> u64 {
        self.micros
    }

    fn delay_ms(&mut self, ms: u32) {
        self.micros += ms as u64 * 1000;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_accepts_legacy_snapshot_with_an_empty_time_journal() {
        let original = MockFlash::new();
        let current = original.snapshot();
        let mut legacy = alloc::vec::Vec::with_capacity(5 * SECTOR_LEN + 8);
        legacy.extend_from_slice(&current[2 * SECTOR_LEN..7 * SECTOR_LEN]);
        legacy.extend_from_slice(&current[7 * SECTOR_LEN..]);

        let mut restored = MockFlash::new();
        assert!(restored.restore(&legacy));
        assert_eq!(restored.peek(Region::TimeA, 0), 0xFF);
        assert_eq!(restored.peek(Region::TimeB, 0), 0xFF);
        assert_eq!(restored.snapshot(), current);
    }
}
