//! PicoSignet firmware entry point (RP2350).
//!
//! Initializes the heap and Embassy, then runs the USB CDC-ACM transport that
//! pumps newline-delimited JSON to `hsm-core`'s dispatcher. The HAL trait impls
//! (flash, entropy, time) live in the sibling modules.
#![no_std]
#![no_main]

extern crate alloc;

mod entropy_hal;
mod flash_hal;
mod led;
mod otp_secret;
mod scrub;
mod security;
mod time_hal;
mod usb;

use core::mem::MaybeUninit;

use embassy_executor::Spawner;
use embedded_alloc::LlffHeap as Heap;

/// Panic policy: relock, wipe SRAM, reset the chip — never halt with secrets in
/// RAM and a stale LED. `lock_slots` is panic-safe here: it only writes the OTP
/// SW_LOCK registers (no allocation, no async, no locks, constant page
/// indices), so it cannot itself panic or deadlock. The full reset reloads
/// those locks, and `hsm-core` always boots `ProdLocked`, so a production
/// device comes back locked and able to read its secret. Trade-off: a
/// deterministic panic during boot now reset-loops instead of halting; that is
/// acceptable (the device is unusable either way, and a loop is visible to the
/// host as repeated enumeration). The async LED is not touched.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    otp_secret::lock_slots();
    scrub::scrub_and_reset()
}

// The panic policy has to hold for faults too: without a handler a HardFault
// (a bus fault, an escalated usage fault, a stack that hit MSPLIM) lands in
// cortex-m-rt's default, which spins forever with the CA key still in SRAM.
// Assembly, because after a stack overflow there is no stack left: a compiled
// handler's first push would fault again and lock the core up. Lift the limit
// and start over from the top of the stack; the frame is never read.
core::arch::global_asm!(
    ".section .text.HardFault, \"ax\"",
    ".global HardFault",
    ".type HardFault, %function",
    ".thumb_func",
    "HardFault:",
    "cpsid i",
    "movs r0, #0",
    "msr msplim, r0",
    "ldr r0, =_stack_start",
    "msr msp, r0",
    "isb",
    "b {fault}",
    fault = sym fault_reset,
);

extern "C" fn fault_reset() -> ! {
    otp_secret::lock_slots();
    scrub::scrub_and_reset()
}

/// Same policy for any exception or interrupt nothing else handles.
#[cortex_m_rt::exception]
unsafe fn DefaultHandler(_irqn: i16) -> ! {
    fault_reset()
}

/// Global heap backing `alloc` in `hsm-core`. 384 KiB of the RP2350's 512 KiB
/// main SRAM: the Argon2id working set (m_cost = 256 KiB) lives here, with
/// headroom for the protocol buffers; the remaining 128 KiB covers stacks,
/// statics, and USB buffers.
#[global_allocator]
static HEAP: Heap = Heap::empty();

const HEAP_SIZE: usize = 384 * 1024;

/// Free heap in bytes, for `status.heapFreeBytes` and the metrics.
pub(crate) fn heap_free() -> usize {
    HEAP.free()
}

/// RP2350 boot block: the bootrom scans the first 4 KiB of flash for this
/// IMAGE_DEF (placed by memory.x right after the vector table) to identify a
/// bootable Arm Secure executable. `picotool seal --sign` extends the block
/// with a signature for secure-boot provisioned devices.
#[link_section = ".start_block"]
#[used]
pub static IMAGE_DEF: embassy_rp::block::ImageDef = embassy_rp::block::ImageDef::secure_exe();

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    // Initialize the global allocator before any `alloc` use.
    {
        static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        // SAFETY: touched exactly once, here, before anything allocates.
        unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE) }
    }

    let p = embassy_rp::init(Default::default());
    usb::run(spawner, p).await;
}
