//! PIN attempt counter and failure backoff.
//!
//! The counter lives in the `PinCounter` sector as a bit-clear tick log: the
//! erased sector (all `0xFF`) means zero attempts; each attempt programs the
//! next byte from `0xFF` toward `0x00`. A correct unlock erases the sector. The
//! tick is written *before* the KEK is derived and the AEAD tag checked, so a
//! power glitch during verification always costs an attempt — it cannot be used
//! to brute-force the PIN for free.
//!
//! A byte counts as a used attempt as soon as it leaves the erased `0xFF`
//! state, so even a half-completed tick program is counted (fail-closed). Up to
//! 4096 attempts fit per erase, far above any sane `max_retries`.
//!
//! NOR note: every tick for counts < 256 lands in page 0, which is programmed
//! incrementally (only ever clearing fresh bits). The Pico's W25Q-class flash
//! permits clearing distinct bits of a page across multiple program ops.

use alloc::vec;

use crate::hal::{FlashStore, HalError, Region, PAGE_LEN, SECTOR_LEN};

/// Number of attempts already used (count of non-`0xFF` bytes from the start).
pub fn count<F: FlashStore>(f: &mut F) -> Result<usize, HalError> {
    let mut buf = vec![0xFFu8; SECTOR_LEN];
    f.read(Region::PinCounter, &mut buf)?;
    let mut n = 0;
    while n < buf.len() && buf[n] != 0xFF {
        n += 1;
    }
    Ok(n)
}

/// Record one attempt by clearing the next byte; returns the new attempt count.
/// Must be called and confirmed *before* deriving the KEK.
///
/// The tick is read back before this returns. A program that reports success
/// without changing the flash (a write-protected sector, a glitched write; the
/// RP2350 ROM flash routines return no status at all) would otherwise leave
/// the counter where it was, and every guess would be free.
pub fn tick<F: FlashStore>(f: &mut F) -> Result<usize, HalError> {
    let n = count(f)?;
    if n >= SECTOR_LEN {
        return Ok(n); // saturated; should never happen with sane max_retries
    }
    let page_idx = n / PAGE_LEN;
    let within = n % PAGE_LEN;
    let mut page = [0xFFu8; PAGE_LEN];
    page[within] = 0x00;
    f.program(Region::PinCounter, page_idx * PAGE_LEN, &page)?;
    let confirmed = count(f)?;
    if confirmed <= n {
        return Err(HalError::Flash);
    }
    Ok(confirmed)
}

/// Reset the counter to zero (on a correct unlock).
pub fn reset<F: FlashStore>(f: &mut F) -> Result<(), HalError> {
    f.erase(Region::PinCounter)
}

/// Backoff before answering a failed unlock: `min(250ms · 2^failed, 30s)`.
pub fn backoff_ms(failed_attempts: u32) -> u32 {
    const BASE: u32 = 250;
    const CAP: u32 = 30_000;
    if failed_attempts >= 7 {
        return CAP;
    }
    (BASE << failed_attempts).min(CAP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testhal::MockFlash;

    #[test]
    fn ticks_and_resets() {
        let mut f = MockFlash::new();
        assert_eq!(count(&mut f).unwrap(), 0);
        assert_eq!(tick(&mut f).unwrap(), 1);
        assert_eq!(tick(&mut f).unwrap(), 2);
        assert_eq!(count(&mut f).unwrap(), 2);
        reset(&mut f).unwrap();
        assert_eq!(count(&mut f).unwrap(), 0);
    }

    #[test]
    fn tick_that_does_not_stick_is_an_error() {
        let mut f = MockFlash::new();
        assert_eq!(tick(&mut f).unwrap(), 1);
        f.set_silent_program_drop(Some(Region::PinCounter));
        assert_eq!(tick(&mut f), Err(HalError::Flash));
        assert_eq!(count(&mut f).unwrap(), 1);
        f.set_silent_program_drop(None);
        assert_eq!(tick(&mut f).unwrap(), 2);
    }

    #[test]
    fn partial_tick_counts_fail_closed() {
        // A half-completed program (byte left at e.g. 0xFE, not 0xFF) still
        // counts as a used attempt.
        let mut f = MockFlash::new();
        f.corrupt(Region::PinCounter, 0, 0xFE);
        assert_eq!(count(&mut f).unwrap(), 1);
    }

    #[test]
    fn backoff_schedule() {
        assert_eq!(backoff_ms(0), 250);
        assert_eq!(backoff_ms(1), 500);
        assert_eq!(backoff_ms(4), 4000);
        assert_eq!(backoff_ms(6), 16000);
        assert_eq!(backoff_ms(7), 30000);
        assert_eq!(backoff_ms(20), 30000);
    }

    // Breaks if the page or in-page offset arithmetic is wrong past one page, or
    // a tick on a full sector erases or wraps the count.
    #[test]
    fn the_counter_keeps_counting_across_pages_and_saturates_when_full() {
        let mut f = MockFlash::new();
        for n in 1..=PAGE_LEN + 3 {
            assert_eq!(tick(&mut f), Ok(n));
        }
        for n in PAGE_LEN + 3..SECTOR_LEN {
            f.corrupt(Region::PinCounter, n, 0x00);
        }
        assert_eq!(tick(&mut f), Ok(SECTOR_LEN));
        assert_eq!(count(&mut f), Ok(SECTOR_LEN));
    }

    // Breaks if a flash error is turned into a zero count, a successful tick or
    // a successful reset.
    #[test]
    fn flash_errors_are_reported_and_leave_the_count_standing() {
        let mut f = MockFlash::new();
        tick(&mut f).unwrap();
        f.set_erase_fault(true);
        assert_eq!(reset(&mut f), Err(HalError::Flash));
        assert_eq!(count(&mut f), Ok(1));
        f.set_read_fault(Some(Region::PinCounter));
        assert_eq!(count(&mut f), Err(HalError::Flash));
        assert_eq!(tick(&mut f), Err(HalError::Flash));
        f.set_read_fault(None);
        assert_eq!(
            count(&mut f),
            Ok(1),
            "a tick that cannot read must not write"
        );
    }
}
