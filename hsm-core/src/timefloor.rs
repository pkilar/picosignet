//! The persisted lower bound on wall-clock time ("time floor").
//!
//! The device has no RTC, so after a reboot it knows the time only from the
//! host. The floor is the latest time the device can vouch for itself. It
//! starts at an anchor, either the first time ever set or a deliberate
//! re-anchor under GPIO15 physical recovery, and then advances with the
//! device's own monotonic uptime. Host-supplied time never moves it, except
//! through the allowance below. The first `setTime` after a reboot must land
//! within [`MAX_DRIFT_SECS`] of the floor.
//!
//! The floor does not see time that passes while the device is unpowered, so
//! after every reboot it lags real time by at least the downtime. To keep
//! honest replugs working, the first `setTime` after a reboot may pull the
//! floor forward toward the host's time, but only out of a drift allowance:
//! at most [`MAX_ALLOWANCE_SECS`], refilled at that rate per day of measured
//! uptime ([`ALLOWANCE_REFILL_SECS`]). A host that lies about the time can
//! therefore push the floor ahead of real time by at most that much per day.
//! Gaps smaller than [`MIN_ABSORB_SECS`] are left alone, which also bounds
//! how often a reboot loop can make the device erase a sector.
//!
//! When downtime keeps exceeding the allowance, the lag grows until the first
//! `setTime` falls outside [`MAX_DRIFT_SECS`]; GPIO15 physical recovery then
//! re-anchors.
//!
//! # Persistence
//!
//! A floor read from a version 2 record is never written back as a new record
//! until the migration ([`TimeFloor::migrate`]): uptime still goes into its
//! tick log, and an absorbed gap is held in RAM only.
//!
//! The floor and remaining allowance are an A/B record
//! ([`TIME_FLOOR`]) in page 0 of `TIME_A`/`TIME_B`. The rest of the record's
//! sector is a bit-clear tick log, like the PIN counter: each byte that has
//! left `0xFF` stands for [`TICK_SECS`] of uptime measured since the record
//! was written. A tick is a single-byte program, not an erase, so the floor
//! can be saved every minute with negligible wear. The record itself is only
//! rewritten when the allowance is used or the tick log fills (every ~2.7 days
//! of uptime). A tick is programmed only once its time has fully elapsed, so a
//! torn tick still counts correctly. Uptime that is not yet a whole tick when
//! power is lost is lost too; that only makes the floor lag, which is the safe
//! direction.

use crate::clock::MAX_DRIFT_SECS;
use crate::hal::{FlashStore, HalError, Monotonic, Region, PAGE_LEN, SECTOR_LEN};
use crate::storage::{record_len, RecordKey, ReplaceError, Stored, TIME_FLOOR};

/// Seconds of measured uptime that one tick byte records.
pub const TICK_SECS: u64 = 60;
/// Most host-claimed time the floor can absorb before uptime earns it back.
pub const MAX_ALLOWANCE_SECS: u64 = MAX_DRIFT_SECS as u64;
/// Measured uptime that refills the allowance from empty to full.
pub const ALLOWANCE_REFILL_SECS: u64 = 86_400;
/// The smallest gap worth absorbing. Smaller gaps stay as lag, so a host
/// cannot make every reboot rewrite (erase) the record.
pub const MIN_ABSORB_SECS: u64 = 60;

const TICK_US: u64 = TICK_SECS * 1_000_000;
/// The record fills page 0; ticks start on page 1.
const TICK_START: usize = PAGE_LEN;
const MAX_TICKS: usize = SECTOR_LEN - TICK_START;

/// Payload: `floor (i64 BE) | allowance (u32 BE)`.
const PAYLOAD_LEN: usize = 12;
/// Payload written before the allowance existed: `floor (i64 BE)`.
const LEGACY_PAYLOAD_LEN: usize = 8;

const _: () = assert!(record_len(PAYLOAD_LEN) <= TICK_START);

/// The floor as persisted, plus where this boot's unsaved uptime starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeFloor {
    /// Floor stored in the current record.
    record_floor: i64,
    /// Allowance stored in the current record.
    record_allowance: u64,
    /// The A/B copy holding the current record and its tick log.
    region: Region,
    /// Tick bytes persisted after the current record.
    ticks: usize,
    /// Monotonic time (µs) at which `persisted()` was the exact floor.
    synced_mono_us: u64,
    /// The record is a version 2 one.
    legacy: bool,
    /// Absorbed seconds held in RAM only (a legacy floor).
    ahead: u64,
    /// The floor from which `record_allowance` refills.
    allowance_since: i64,
}

impl TimeFloor {
    /// Load the floor at boot. `Ok(None)` means no floor was ever set (both
    /// copies erased). A record that exists but cannot be read or decoded is
    /// an error, so the caller can fail closed.
    pub fn load<F: FlashStore, M: Monotonic>(
        f: &mut F,
        m: &M,
        key: &RecordKey,
    ) -> Result<Option<Self>, HalError> {
        let Some((region, payload)) = TIME_FLOOR.read_latest_fail_closed_located(f, key)? else {
            return Ok(None);
        };
        let (record_floor, record_allowance) = decode(payload.content()).ok_or(HalError::Flash)?;
        let ticks = count_ticks(f, region)?;
        Ok(Some(TimeFloor {
            record_floor,
            record_allowance,
            region,
            ticks,
            synced_mono_us: m.now_micros(),
            legacy: matches!(payload, Stored::Legacy(_)),
            ahead: 0,
            allowance_since: record_floor,
        }))
    }

    /// Persist a new floor and allowance as a fresh record (an anchor, or the
    /// floor after absorbing a gap) and track it from now.
    pub fn store<F: FlashStore, M: Monotonic>(
        f: &mut F,
        m: &M,
        key: &RecordKey,
        floor: i64,
        allowance: u64,
    ) -> Result<Self, HalError> {
        Self::store_synced(f, key, floor, allowance, m.now_micros())
    }

    fn store_synced<F: FlashStore>(
        f: &mut F,
        key: &RecordKey,
        floor: i64,
        allowance: u64,
        synced_mono_us: u64,
    ) -> Result<Self, HalError> {
        let allowance = allowance.min(MAX_ALLOWANCE_SECS);
        let region = TIME_FLOOR.write_located(f, key, &encode(floor, allowance))?;
        Ok(TimeFloor {
            record_floor: floor,
            record_allowance: allowance,
            region,
            ticks: 0,
            synced_mono_us,
            legacy: false,
            ahead: 0,
            allowance_since: floor,
        })
    }

    /// Whether the floor was read from a version 2 record.
    pub fn is_legacy(&self) -> bool {
        self.legacy
    }

    /// Move a legacy floor to what [`Self::absorb`] returned, in RAM only.
    pub fn hold<M: Monotonic>(&mut self, m: &M, floor: i64, allowance: u64) {
        let gained = u64::try_from(floor.saturating_sub(self.now(m))).unwrap_or(0);
        self.ahead = self.ahead.saturating_add(gained);
        self.record_allowance = allowance;
        self.allowance_since = floor;
    }

    /// Store the floor as it is now in both copies, leaving no older record.
    /// `self` is not updated: [`Self::load`] again.
    pub fn migrate<F: FlashStore, M: Monotonic>(
        &self,
        f: &mut F,
        m: &M,
        key: &RecordKey,
    ) -> Result<(), ReplaceError> {
        let floor = self.now(m);
        TIME_FLOOR.replace(f, key, &encode(floor, self.allowance_at(floor)))
    }

    /// The floor a reboot right now would load.
    fn persisted(&self) -> i64 {
        add_secs(self.record_floor, self.ticks as u64 * TICK_SECS)
    }

    /// The floor now: the persisted floor plus uptime not yet saved.
    pub fn now<M: Monotonic>(&self, m: &M) -> i64 {
        let unsaved = m.now_micros().saturating_sub(self.synced_mono_us) / 1_000_000;
        add_secs(add_secs(self.persisted(), self.ahead), unsaved)
    }

    /// The allowance available once the floor has reached `floor`. It grows
    /// with the uptime measured since the record was written.
    fn allowance_at(&self, floor: i64) -> u64 {
        let measured = u64::try_from(floor.saturating_sub(self.allowance_since)).unwrap_or(0);
        let earned = measured.saturating_mul(MAX_ALLOWANCE_SECS) / ALLOWANCE_REFILL_SECS;
        self.record_allowance
            .saturating_add(earned)
            .min(MAX_ALLOWANCE_SECS)
    }

    /// For the first `setTime` after a reboot: the `(floor, allowance)` to
    /// store when `host_unix` is ahead of the floor. The floor moves forward
    /// by as much of the gap as the allowance covers. `None` when the host is
    /// not ahead, or the movement would be under [`MIN_ABSORB_SECS`].
    pub fn absorb<M: Monotonic>(&self, m: &M, host_unix: i64) -> Option<(i64, u64)> {
        let floor = self.now(m);
        let ahead = u64::try_from(host_unix.saturating_sub(floor)).ok()?;
        let allowance = self.allowance_at(floor);
        let absorbed = ahead.min(allowance);
        if absorbed < MIN_ABSORB_SECS {
            return None;
        }
        Some((add_secs(floor, absorbed), allowance - absorbed))
    }

    /// Save every whole tick of uptime since the last save. The dispatcher
    /// calls this on each request; it writes nothing until a tick is due.
    ///
    /// On an error the in-memory floor keeps counting from the last tick
    /// that verifiably reached flash, so the next call retries.
    pub fn save_uptime<F: FlashStore, M: Monotonic>(
        &mut self,
        f: &mut F,
        m: &M,
        key: &RecordKey,
    ) -> Result<(), HalError> {
        let elapsed = m.now_micros().saturating_sub(self.synced_mono_us);
        let mut due = usize::try_from(elapsed / TICK_US).unwrap_or(usize::MAX);
        // A legacy floor gets no new record: what its log cannot hold stays
        // unsaved.
        if self.legacy {
            due = due.min(MAX_TICKS - self.ticks);
        }
        if due == 0 {
            return Ok(());
        }
        let synced_after = self
            .synced_mono_us
            .saturating_add((due as u64).saturating_mul(TICK_US));

        if due > MAX_TICKS - self.ticks {
            // The log is full: start a new record holding the progress so far.
            let floor = add_secs(self.persisted(), (due as u64).saturating_mul(TICK_SECS));
            let allowance = self.allowance_at(floor);
            *self = Self::store_synced(f, key, floor, allowance, synced_after)?;
            return Ok(());
        }

        let first = TICK_START + self.ticks;
        let end = first + due;
        let programmed = program_ticks(f, self.region, first, end);
        // Count what actually reached flash whatever program() reported:
        // the ROM routines return no status at all.
        let counted = count_ticks(f, self.region)?;
        let gained = counted.saturating_sub(self.ticks).min(due);
        self.ticks += gained;
        self.synced_mono_us += gained as u64 * TICK_US;
        programmed?;
        if gained < due {
            return Err(HalError::Flash);
        }
        Ok(())
    }
}

fn add_secs(t: i64, secs: u64) -> i64 {
    t.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX))
}

fn encode(floor: i64, allowance: u64) -> [u8; PAYLOAD_LEN] {
    let mut out = [0u8; PAYLOAD_LEN];
    out[..8].copy_from_slice(&floor.to_be_bytes());
    // `allowance <= MAX_ALLOWANCE_SECS`, far inside u32.
    let allowance = u32::try_from(allowance).unwrap_or(u32::MAX);
    out[8..].copy_from_slice(&allowance.to_be_bytes());
    out
}

fn decode(payload: &[u8]) -> Option<(i64, u64)> {
    let floor = i64::from_be_bytes(payload.get(..8)?.try_into().ok()?);
    match payload.len() {
        // A record from before the allowance existed gets a full one, as a
        // fresh anchor does.
        LEGACY_PAYLOAD_LEN => Some((floor, MAX_ALLOWANCE_SECS)),
        PAYLOAD_LEN => {
            let allowance = u32::from_be_bytes(payload[8..].try_into().ok()?);
            Some((floor, u64::from(allowance).min(MAX_ALLOWANCE_SECS)))
        }
        _ => None,
    }
}

/// Tick bytes in `region`: those that left `0xFF`, counted from the start of
/// the log up to the first erased byte.
fn count_ticks<F: FlashStore>(f: &mut F, region: Region) -> Result<usize, HalError> {
    let mut sector = alloc::vec![0xFFu8; SECTOR_LEN];
    f.read(region, &mut sector)?;
    Ok(sector[TICK_START..]
        .iter()
        .take_while(|&&b| b != 0xFF)
        .count())
}

/// Clear the tick bytes at sector offsets `first..end`, one program per page.
fn program_ticks<F: FlashStore>(
    f: &mut F,
    region: Region,
    first: usize,
    end: usize,
) -> Result<(), HalError> {
    let mut offset = first;
    while offset < end {
        let page_start = offset - offset % PAGE_LEN;
        let page_end = (page_start + PAGE_LEN).min(end);
        let mut page = [0xFFu8; PAGE_LEN];
        page[offset - page_start..page_end - page_start].fill(0x00);
        f.program(region, page_start, &page)?;
        offset = page_end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::mock_key;
    use crate::testhal::{MockClock, MockFlash};

    const T0: i64 = 1_700_000_000;

    fn reload(f: &mut MockFlash) -> TimeFloor {
        TimeFloor::load(f, &MockClock::new(), &mock_key())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn erased_flash_has_no_floor() {
        let mut f = MockFlash::new();
        assert_eq!(
            TimeFloor::load(&mut f, &MockClock::new(), &mock_key()),
            Ok(None)
        );
    }

    #[test]
    fn floor_follows_saved_uptime_across_reboots() {
        let mut f = MockFlash::new();
        let mut m = MockClock::new();
        let mut tf = TimeFloor::store(&mut f, &m, &mock_key(), T0, 0).unwrap();
        m.advance_secs(125);
        assert_eq!(tf.now(&m), T0 + 125);
        tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
        // Two whole ticks reached flash; the 5 s remainder did not.
        assert_eq!(reload(&mut f).now(&MockClock::new()), T0 + 120);
        assert_eq!(tf.now(&m), T0 + 125);
        m.advance_secs(55);
        tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
        assert_eq!(reload(&mut f).now(&MockClock::new()), T0 + 180);
    }

    #[test]
    fn ticks_fill_pages_and_roll_into_a_new_record() {
        let mut f = MockFlash::new();
        let mut m = MockClock::new();
        let mut tf = TimeFloor::store(&mut f, &m, &mock_key(), T0, 0).unwrap();
        let first_region = tf.region;
        // Save once per minute across a page boundary.
        for minute in 1..=300 {
            m.advance_secs(TICK_SECS);
            tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
            assert_eq!(reload(&mut f).now(&MockClock::new()), T0 + minute * 60);
        }
        // One long gap that overflows the log moves to the other copy.
        m.advance_secs(MAX_TICKS as u64 * TICK_SECS);
        tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
        assert_ne!(tf.region, first_region);
        let expected = T0 + (300 + MAX_TICKS as i64) * 60;
        assert_eq!(reload(&mut f).now(&MockClock::new()), expected);
        assert_eq!(tf.now(&m), expected);
    }

    #[test]
    fn allowance_refills_with_uptime_and_caps() {
        let mut f = MockFlash::new();
        let mut m = MockClock::new();
        let tf = TimeFloor::store(&mut f, &m, &mock_key(), T0, 0).unwrap();
        // Nothing to absorb from an empty allowance.
        assert_eq!(tf.absorb(&m, T0 + 600), None);
        m.advance_secs(ALLOWANCE_REFILL_SECS / 2);
        let floor = T0 + ALLOWANCE_REFILL_SECS as i64 / 2;
        assert_eq!(tf.absorb(&m, floor + 600), Some((floor + 450, 0)));
        m.advance_secs(ALLOWANCE_REFILL_SECS * 3);
        let floor = T0 + ALLOWANCE_REFILL_SECS as i64 * 7 / 2;
        assert_eq!(tf.absorb(&m, floor + 100), Some((floor + 100, 800)));
        assert_eq!(tf.absorb(&m, floor + 5000), Some((floor + 900, 0)));
    }

    #[test]
    fn small_or_backward_gaps_are_not_absorbed() {
        let mut f = MockFlash::new();
        let m = MockClock::new();
        let tf = TimeFloor::store(&mut f, &m, &mock_key(), T0, MAX_ALLOWANCE_SECS).unwrap();
        assert_eq!(tf.absorb(&m, T0 - 300), None);
        assert_eq!(tf.absorb(&m, T0), None);
        assert_eq!(tf.absorb(&m, T0 + MIN_ABSORB_SECS as i64 - 1), None);
        assert_eq!(
            tf.absorb(&m, T0 + MIN_ABSORB_SECS as i64),
            Some((
                T0 + MIN_ABSORB_SECS as i64,
                MAX_ALLOWANCE_SECS - MIN_ABSORB_SECS
            ))
        );
    }

    #[test]
    fn legacy_record_loads_with_full_allowance() {
        let mut f = MockFlash::new();
        TIME_FLOOR
            .write(&mut f, &mock_key(), &T0.to_be_bytes())
            .unwrap();
        let tf = reload(&mut f);
        assert_eq!(tf.now(&MockClock::new()), T0);
        assert_eq!(tf.absorb(&MockClock::new(), T0 + 5000), Some((T0 + 900, 0)));
    }

    #[test]
    fn malformed_record_is_an_error() {
        let mut f = MockFlash::new();
        TIME_FLOOR.write(&mut f, &mock_key(), b"short").unwrap();
        assert_eq!(
            TimeFloor::load(&mut f, &MockClock::new(), &mock_key()),
            Err(HalError::Flash)
        );
    }

    #[test]
    fn lost_tick_is_reported_and_retried() {
        let mut f = MockFlash::new();
        let mut m = MockClock::new();
        let mut tf = TimeFloor::store(&mut f, &m, &mock_key(), T0, 0).unwrap();
        f.set_silent_program_drop(Some(tf.region));
        m.advance_secs(120);
        assert_eq!(
            tf.save_uptime(&mut f, &m, &mock_key()),
            Err(HalError::Flash)
        );
        // Nothing reached flash, and RAM does not pretend it did.
        assert_eq!(reload(&mut f).now(&MockClock::new()), T0);
        assert_eq!(tf.now(&m), T0 + 120);
        f.set_silent_program_drop(None);
        tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
        assert_eq!(reload(&mut f).now(&MockClock::new()), T0 + 120);
    }

    // Breaks if the refill rounds up, or MIN_ABSORB_SECS is compared with the
    // gap instead of with what can be absorbed.
    #[test]
    fn allowance_refill_rounds_down_to_whole_seconds() {
        let mut f = MockFlash::new();
        let per_second = ALLOWANCE_REFILL_SECS / MAX_ALLOWANCE_SECS;
        let needed = MIN_ABSORB_SECS * per_second;
        assert_eq!(needed, 5760);
        let mut m = MockClock::new();
        let tf = TimeFloor::store(&mut f, &m, &mock_key(), T0, 0).unwrap();
        m.advance_secs(needed - 1);
        // 59 s earned: a large gap, but less than the smallest absorption.
        assert_eq!(tf.absorb(&m, T0 + 100_000), None);
        m.advance_secs(1);
        let floor = T0 + needed as i64;
        assert_eq!(
            tf.absorb(&m, floor + 100_000),
            Some((floor + MIN_ABSORB_SECS as i64, 0))
        );
    }

    // Breaks if a new record after a full tick log drops the floor or the
    // earned allowance, or if storing an absorbed floor refunds what it used.
    #[test]
    fn rollover_keeps_floor_and_allowance_and_absorbing_spends_it() {
        let mut f = MockFlash::new();
        let mut m = MockClock::new();
        let mut tf = TimeFloor::store(&mut f, &m, &mock_key(), T0, 0).unwrap();
        let uptime = (MAX_TICKS as u64 + 1) * TICK_SECS;
        m.advance_secs(uptime);
        tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
        let floor = T0 + uptime as i64;
        let loaded = reload(&mut f);
        assert_eq!(loaded.now(&MockClock::new()), floor);
        assert_eq!(loaded.record_allowance, MAX_ALLOWANCE_SECS);

        let (new_floor, left) = tf.absorb(&m, floor + 600).unwrap();
        assert_eq!((new_floor, left), (floor + 600, MAX_ALLOWANCE_SECS - 600));
        let tf = TimeFloor::store(&mut f, &m, &mock_key(), new_floor, left).unwrap();
        assert_eq!(
            tf.absorb(&m, new_floor + 5000),
            Some((new_floor + 300, 0)),
            "only what was left"
        );
    }

    // Breaks if a record written after the highest sequence number loses to it,
    // or its tick log is looked for in the wrong copy.
    #[test]
    fn the_floor_and_its_ticks_survive_the_sequence_wrap() {
        let mut f = MockFlash::new();
        let mut m = MockClock::new();
        crate::storage::plant_record(&mut f, Region::TimeA, u32::MAX, &encode(T0, 0));
        let mut tf = TimeFloor::store(&mut f, &m, &mock_key(), T0 + 10, 0).unwrap();
        assert_eq!(reload(&mut f).now(&MockClock::new()), T0 + 10);
        m.advance_secs(TICK_SECS);
        tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
        assert_eq!(reload(&mut f).now(&MockClock::new()), T0 + 70);
        TimeFloor::store(&mut f, &m, &mock_key(), T0 + 100, 0).unwrap();
        assert_eq!(reload(&mut f).now(&MockClock::new()), T0 + 100);
    }

    // Breaks if any floor or allowance arithmetic wraps or panics instead of
    // saturating, or a stored allowance above the cap is believed.
    #[test]
    fn arithmetic_saturates_at_the_extremes_and_the_allowance_stays_capped() {
        let mut f = MockFlash::new();
        let mut m = MockClock::new();
        let mut tf = TimeFloor::store(&mut f, &m, &mock_key(), i64::MAX - 10, u64::MAX).unwrap();
        assert_eq!(tf.record_allowance, MAX_ALLOWANCE_SECS);
        m.advance_secs(120);
        assert_eq!(tf.now(&m), i64::MAX);
        tf.save_uptime(&mut f, &m, &mock_key()).unwrap();
        assert_eq!(reload(&mut f).now(&MockClock::new()), i64::MAX);
        assert_eq!(tf.absorb(&m, i64::MIN), None);
        assert_eq!(tf.absorb(&m, i64::MAX), None);

        let tf = TimeFloor::store(&mut f, &m, &mock_key(), i64::MIN, MAX_ALLOWANCE_SECS).unwrap();
        assert_eq!(tf.absorb(&m, i64::MAX), Some((i64::MIN + 900, 0)));
        assert_eq!(tf.absorb(&m, i64::MIN), None);

        let mut raw = [0xFFu8; PAYLOAD_LEN];
        raw[..8].copy_from_slice(&T0.to_be_bytes());
        let mut f = MockFlash::new();
        TIME_FLOOR.write(&mut f, &mock_key(), &raw).unwrap();
        assert_eq!(reload(&mut f).record_allowance, MAX_ALLOWANCE_SECS);
    }
}
