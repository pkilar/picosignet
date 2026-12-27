//! Wiping SRAM on the way out of the running firmware.
//!
//! On the RP2350 `SCB::sys_reset` resets only the core
//! (embassy-rp-0.3.1 `src/lib.rs:603-618`): SRAM keeps every secret, and the
//! OTP SW_LOCKs stay set, so the next boot could not read the device secret.
//! Both exits here zero all of SRAM first; the reset they end in reloads the
//! locks.
//!
//! The wipe is one assembly block that uses registers only, so it needs
//! neither the stack nor any static it is overwriting. Nothing else writes
//! SRAM meanwhile: interrupts are masked, core 1 is never started, and the one
//! DMA channel in use (the LED's) only reads from SRAM.

use core::arch::asm;
use core::ptr::addr_of;

unsafe extern "C" {
    // memory.x and cortex-m-rt's link.x.
    static __sram_start: u32;
    static __sram_end: u32;
    static _stack_start: u32;
}

/// Zero every word of SRAM. `cpsid i` comes first: an interrupt handler would
/// run on zeroed statics. Registers: `{word}` cursor, `{end}`, `{zero}`.
macro_rules! wipe_sram {
    () => {
        "cpsid i
         2:
         str {zero}, [{word}], #4
         cmp {word}, {end}
         blo 2b
         dsb"
    };
}

/// Every power-on state machine stage except the two oscillators. The OTP stage
/// (bit 1) is what reloads the SW_LOCKs; bit positions from rp-pac-7.0.0
/// `src/rp235x/psm/regs.rs` (`Wdsel`). embassy-rp-0.3.1 `src/watchdog.rs:71-72`
/// selects `0x1fffc`, an RP2040 mask that on this chip leaves OTP out.
fn reset_selection() -> u32 {
    let mut stages = rp_pac::psm::regs::Wdsel(0x01ff_ffff);
    stages.set_rosc(false);
    stages.set_xosc(false);
    stages.0
}

/// `WATCHDOG.CTRL` values for an immediate reset, written in the order of
/// embassy-rp-0.3.1 `src/watchdog.rs:102-110`: enable, then trigger. Both
/// resets clear `WATCHDOG.SCRATCH4` first: the boot ROM reads a magic value
/// there as a request to boot somewhere else, and this is a plain reset
/// (pico-sdk `watchdog_reboot` does the same).
fn watchdog_words() -> (u32, u32) {
    let mut enable = rp_pac::watchdog::regs::Ctrl(0);
    enable.set_enable(true);
    let mut trigger = rp_pac::watchdog::regs::Ctrl(0);
    trigger.set_trigger(true);
    (enable.0, trigger.0)
}

/// Zero SRAM, then reset the whole chip. For the panic and fault handlers.
#[inline(never)]
pub fn scrub_and_reset() -> ! {
    let (enable, trigger) = watchdog_words();
    // SAFETY: the block never returns, so overwriting the stack and every
    // static is unobservable to Rust. Between the first write to SRAM and the
    // reset it touches only registers and the two peripheral registers.
    unsafe {
        asm!(
            wipe_sram!(),
            "str {zero}, [{scratch4}]
             str {sel}, [{wdsel}]
             str {enable}, [{ctrl}]
             str {trigger}, [{ctrl}]
             dsb
             3:
             b 3b",
            word = in(reg) addr_of!(__sram_start),
            end = in(reg) addr_of!(__sram_end),
            zero = in(reg) 0u32,
            scratch4 = in(reg) rp_pac::WATCHDOG.scratch4().as_ptr(),
            sel = in(reg) reset_selection(),
            wdsel = in(reg) rp_pac::PSM.wdsel().as_ptr(),
            ctrl = in(reg) rp_pac::WATCHDOG.ctrl().as_ptr(),
            enable = in(reg) enable,
            trigger = in(reg) trigger,
            options(noreturn, nostack),
        )
    }
}

/// Zero SRAM, then reboot into the USB bootloader, which must find nothing in
/// it. For an accepted `rebootBootloader`.
#[inline(never)]
pub fn scrub_and_reboot_to_bootsel() -> ! {
    // SAFETY: as in `scrub_and_reset`. The stack is not used again until SP has
    // been put back to its top, and the function branched to never returns and
    // needs no initialised static.
    unsafe {
        asm!(
            wipe_sram!(),
            "msr msp, {top}
             isb
             b {reboot}",
            word = in(reg) addr_of!(__sram_start),
            end = in(reg) addr_of!(__sram_end),
            zero = in(reg) 0u32,
            top = in(reg) addr_of!(_stack_start),
            reboot = sym reboot_to_bootsel,
            options(noreturn),
        )
    }
}

/// Runs on a fresh stack over zeroed SRAM, interrupts masked. The ROM lookup
/// behind `reboot` reads only the boot ROM (embassy-rp-0.3.1
/// `src/rom_data/rp235x.rs:88-99`; its pointer cache, a feature not enabled
/// here, would be valid when zero too).
extern "C" fn reboot_to_bootsel() -> ! {
    // RP2350 bootrom reboot (datasheet §5.4.8.24):
    // REBOOT_TYPE_BOOTSEL (0x0002) | NO_RETURN_ON_SUCCESS (0x0100).
    // The ROM resets through the watchdog after `delay_ms`, so the delay must
    // not be 0: a watchdog loaded with 0 never fires, and with
    // NO_RETURN_ON_SUCCESS the ROM then spins forever with USB still attached
    // (seen on hardware). 10 ms is what pico-sdk's `rom_reset_usb_boot` passes.
    // It returns only on failure, and the error code changes nothing: with
    // SRAM gone the only way on is a reset.
    embassy_rp::rom_data::reboot(0x0102, 10, 0, 0);
    reset_chip()
}

/// The full chip reset of [`scrub_and_reset`], for after the wipe.
fn reset_chip() -> ! {
    let (enable, trigger) = watchdog_words();
    rp_pac::WATCHDOG.scratch4().write_value(0);
    rp_pac::PSM
        .wdsel()
        .write_value(rp_pac::psm::regs::Wdsel(reset_selection()));
    rp_pac::WATCHDOG
        .ctrl()
        .write_value(rp_pac::watchdog::regs::Ctrl(enable));
    rp_pac::WATCHDOG
        .ctrl()
        .write_value(rp_pac::watchdog::regs::Ctrl(trigger));
    loop {
        cortex_m::asm::wfe();
    }
}
