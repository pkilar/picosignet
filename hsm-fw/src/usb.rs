//! USB CDC-ACM transport: enumerate as a serial port and pump
//! newline-delimited JSON to the `hsm-core` dispatcher, while driving the
//! on-board WS2812 status LED from the device state.

use core::sync::atomic::{AtomicBool, Ordering};

use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_futures::select::{select, Either};
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Input, Pull};
use embassy_rp::peripherals::{PIO0, TRNG, USB};
use embassy_rp::pio::{InterruptHandler as PioInterruptHandler, Pio};
use embassy_rp::pio_programs::ws2812::{PioWs2812, PioWs2812Program};
use embassy_rp::trng::{InterruptHandler as TrngInterruptHandler, Trng};
use embassy_rp::usb::{Driver, InterruptHandler as UsbInterruptHandler};
use embassy_rp::Peripherals;
use embassy_time::{with_timeout, Duration, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, ControlChanged, Receiver, Sender, State};
use embassy_usb::driver::EndpointError;
use embassy_usb::{Builder, Config};
use static_cell::StaticCell;
use zeroize::{Zeroize, Zeroizing};

use hsm_core::dispatch::Hsm;
use hsm_core::lineio::{Event, LineAssembler, TOO_LONG_RESPONSE};

use crate::entropy_hal::{boot_noise, TrngEntropy};
use crate::flash_hal::EmbassyFlash;
use crate::led::StatusLed;
use crate::time_hal::EmbassyClock;

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => UsbInterruptHandler<USB>;
    PIO0_IRQ_0 => PioInterruptHandler<PIO0>;
    TRNG_IRQ => TrngInterruptHandler<TRNG>;
});

const PACKET: usize = 64;

/// Set by [`ResetHandler`] on a USB bus reset, suspend, de-configuration or
/// bus power loss. The protocol loop
/// polls and clears it, re-locking a production device rather than relying
/// only on `session()`'s own `Result` return — a suspend need not error a
/// pending endpoint read the way a physical unplug or bus reset typically
/// does, so a device left plugged into a suspended host could otherwise stay
/// `ProdReady` indefinitely. `docs/THREAT_MODEL.md` and the state-machine
/// diagram in `hsm_core::state` both document "lock / USB reset / suspend" as
/// a re-lock trigger; this is what actually implements it.
static RELOCK_REQUESTED: AtomicBool = AtomicBool::new(false);

/// `embassy_usb::Handler` that only observes bus-level events that end a
/// host's use of the device, to flip [`RELOCK_REQUESTED`]. Registered with the
/// `Builder` in [`run`].
struct ResetHandler;

impl embassy_usb::Handler for ResetHandler {
    fn reset(&mut self) {
        RELOCK_REQUESTED.store(true, Ordering::Relaxed);
    }
    // A host can hand the device to someone else without a bus reset: a VM
    // detach or a driver unbind sends SET_CONFIGURATION(0), which resets
    // neither the bus nor the CDC control state (DTR), so the port-close edge
    // is never seen either.
    fn configured(&mut self, configured: bool) {
        if !configured {
            RELOCK_REQUESTED.store(true, Ordering::Relaxed);
        }
    }
    fn enabled(&mut self, enabled: bool) {
        if !enabled {
            RELOCK_REQUESTED.store(true, Ordering::Relaxed);
        }
    }
    fn suspended(&mut self, suspended: bool) {
        if suspended {
            RELOCK_REQUESTED.store(true, Ordering::Relaxed);
        }
    }
}

/// USB serial number: lowercase hex of the 8-byte chip id, identical to the
/// `status.serial` string `hsm-core` derives from `unique_id()` (big-endian
/// bytes of `get_chipid()`, all zeros if the OTP read fails, the same fallback
/// as `EmbassyFlash::new`). Lets the OS and host tooling tell units apart.
fn usb_serial() -> &'static str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    static SERIAL: StaticCell<[u8; 16]> = StaticCell::new();
    let id = embassy_rp::otp::get_chipid()
        .map(u64::to_be_bytes)
        .unwrap_or([0u8; 8]);
    let buf = SERIAL.init([b'0'; 16]);
    for (i, b) in id.iter().enumerate() {
        buf[2 * i] = HEX[(b >> 4) as usize];
        buf[2 * i + 1] = HEX[(b & 0xf) as usize];
    }
    // The buffer is pure ASCII hex, so this cannot fail; the fallback only
    // keeps the path panic-free.
    core::str::from_utf8(buf).unwrap_or("0000000000000000")
}

/// Build the USB device + status LED and run them with the protocol loop.
pub async fn run(_spawner: Spawner, p: Peripherals) {
    // GPIO15 is sampled only once, during boot. Its boot-latched value is a
    // local physical recovery capability, never a protocol-controlled flag.
    let physical_recovery_authorized = {
        let recovery = Input::new(p.PIN_15, Pull::Up);
        // Let the internal pull-up charge the pin before reading it: sampled
        // immediately, a floating pin can still read low. Then require three
        // samples ~1 ms apart to all be low, so a single noisy read cannot
        // latch recovery. Still sampled only here, never again.
        Timer::after_millis(2).await;
        let mut all_low = true;
        for i in 0..3 {
            if i > 0 {
                Timer::after_millis(1).await;
            }
            all_low &= recovery.is_low();
        }
        all_low
    };
    // Arm the voltage-glitch detectors before anything touches key material;
    // the config locks until next reset.
    let glitch_armed = crate::security::arm_glitch_detectors();

    let driver = Driver::new(p.USB, Irqs);

    let mut config = Config::new(0x1209, 0x000A);
    config.manufacturer = Some("PicoSignet");
    config.product = Some("PicoSignet");
    config.serial_number = Some(usb_serial());
    config.max_power = 100;
    config.max_packet_size_0 = PACKET as u8;
    config.device_class = 0xEF;
    config.device_sub_class = 0x02;
    config.device_protocol = 0x01;
    config.composite_with_iads = true;

    static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static MSOS_DESC: StaticCell<[u8; 128]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 128]> = StaticCell::new();
    static STATE: StaticCell<State> = StaticCell::new();

    let mut builder = Builder::new(
        driver,
        config,
        CONFIG_DESC.init([0; 256]),
        BOS_DESC.init([0; 256]),
        MSOS_DESC.init([0; 128]),
        CONTROL_BUF.init([0; 128]),
    );

    let class = CdcAcmClass::new(&mut builder, STATE.init(State::new()), PACKET as u16);
    // Split so the session can wait on DTR/RTS changes alongside reads.
    let (mut tx, mut rx, mut ctl) = class.split_with_control();

    static RESET_HANDLER: StaticCell<ResetHandler> = StaticCell::new();
    builder.handler(RESET_HANDLER.init(ResetHandler));

    let mut usb = builder.build();

    // Status LED: WS2812 on GPIO16 (PIO0/SM0, DMA0) — Waveshare RP2350-One.
    let Pio {
        mut common, sm0, ..
    } = Pio::new(p.PIO0, Irqs);
    let ws_program = PioWs2812Program::new(&mut common);
    let mut led = StatusLed::new(PioWs2812::new(
        &mut common,
        sm0,
        p.DMA_CH0,
        p.PIN_16,
        &ws_program,
    ));

    let usb_fut = usb.run();

    let proto_fut = async {
        let mut entropy = TrngEntropy::new(Trng::new(p.TRNG, Irqs, TrngEntropy::config()));
        // First boot burns the per-device OTP secret; every boot loads it,
        // then the runtime SW_LOCK makes its pages unreadable (even to us)
        // until the next reset. On failure the device still boots — status
        // stays reachable — but every KEK operation fails closed.
        let device_secret = crate::otp_secret::load_or_provision(&mut entropy);
        crate::otp_secret::lock_slots();
        let flash = EmbassyFlash::new(p.FLASH, device_secret);
        let mut hsm = Hsm::boot(entropy, EmbassyClock, flash);
        hsm.set_physical_recovery_authorized(physical_recovery_authorized);
        hsm.set_security_flags(
            glitch_armed,
            crate::security::secure_boot_enabled(),
            crate::security::last_reset_was_glitch(),
        );
        // Fold boot SRAM noise into the DRBG (additive; the TRNG stays the
        // primary, health-checked source).
        hsm.mix_entropy(&boot_noise());
        led.set_state(hsm.state()).await;

        loop {
            rx.wait_connection().await;
            let _ = session(&mut tx, &mut rx, &mut ctl, &mut hsm, &mut led).await;
            // The connection just dropped for some reason (unplug, bus reset,
            // an I/O error) — a production device must not stay unlocked once
            // the host that unlocked it is gone. Also clear the flag so a
            // suspend that fires without ever erroring `session` (handled
            // inline inside it) doesn't leave a stale relock pending forever.
            RELOCK_REQUESTED.store(false, Ordering::Relaxed);
            hsm.relock_on_transport_reset();
            led.set_state(hsm.state()).await;
        }
    };

    join(usb_fut, proto_fut).await;
}

async fn session<'c, 't, 'f, 'l>(
    tx: &mut Sender<'c, Driver<'c, USB>>,
    rx: &mut Receiver<'c, Driver<'c, USB>>,
    ctl: &mut ControlChanged<'c>,
    hsm: &mut Hsm<TrngEntropy<'t>, EmbassyClock, EmbassyFlash<'f>>,
    led: &mut StatusLed<'l>,
) -> Result<(), EndpointError> {
    let mut asm = LineAssembler::new();
    // Packets and lines carry PINs: wiped after use and when the session ends.
    let mut packet = Zeroizing::new([0u8; PACKET]);
    let mut port = PortState::new(rx.dtr());
    loop {
        // Wait for either a packet or a control-line change (DTR/RTS/line
        // coding). Dropping the pending `read_packet` future when the control
        // branch wins cannot lose data: the embassy-rp OUT endpoint `read`
        // is one `poll_fn` that stays Pending until the hardware buffer holds
        // a packet, and everything after it (copying out, re-arming the
        // buffer) is synchronous with no further await. A packet that arrives
        // stays in the endpoint buffer, un-acknowledged, until the next
        // `read_packet` call picks it up, and `packet` is only written once
        // the read has completed.
        let n = match select(rx.read_packet(&mut packet[..]), ctl.control_changed()).await {
            Either::First(r) => r?,
            Either::Second(()) => {
                if port.update(rx.dtr()) {
                    end_opener(&mut asm, hsm, led).await;
                }
                continue;
            }
        };
        if port.closed {
            // Bytes still in flight from an opener that has since closed the
            // port. They must not become the start of the next opener's line.
            continue;
        }
        for &b in &packet[..n] {
            match asm.push(b) {
                Some(Event::Line(line)) => {
                    let line = Zeroizing::new(line);
                    // A host that closed the port drops DTR; do not serve the
                    // next request in the state the previous opener left, and
                    // drop this line, which may hold bytes from both sides of
                    // the close. Residual window: a close+reopen that
                    // completes entirely inside one blocking `process_line`
                    // (DTR low then high again before this check) is not
                    // observed.
                    if port.update(rx.dtr()) {
                        end_opener(&mut asm, hsm, led).await;
                        break;
                    }
                    // A suspend need not error the endpoint the way a reset or
                    // unplug typically does, so this session might still be
                    // "connected" per `wait_connection` — catch it here too,
                    // before honoring the next request, rather than only
                    // after the connection eventually drops.
                    if RELOCK_REQUESTED.swap(false, Ordering::Relaxed) {
                        hsm.relock_on_transport_reset();
                    }
                    led.busy().await;
                    hsm.set_heap_free(crate::heap_free() as u64);
                    let resp = hsm.process_line(&line);
                    led.set_state(hsm.state()).await;
                    // Consume the request before the write: if the ack cannot
                    // be delivered the session ends here, and a flag left set
                    // would reboot on a later opener's request instead.
                    let reboot = hsm.take_reboot_requested();
                    write_framed(tx, &resp).await?;
                    if reboot {
                        // SRAM survives the ROM reboot, and until PICOBOOT is
                        // disabled the bootloader will read it out for anyone
                        // on the bus: drop the live CA key and KEK first.
                        hsm.relock_on_transport_reset();
                        led.set_state(hsm.state()).await;
                        // Let the ack drain to the host, then reset to BOOTSEL.
                        Timer::after_millis(80).await;
                        // RP2350 bootrom reboot (datasheet §5.4.8.24):
                        // REBOOT_TYPE_BOOTSEL (0x0002) | NO_RETURN_ON_SUCCESS (0x0100).
                        // The ROM resets through the watchdog after `delay_ms`,
                        // so the delay must not be 0: a watchdog loaded with 0
                        // never fires, and with NO_RETURN_ON_SUCCESS the ROM
                        // then spins forever with USB still attached (seen on
                        // hardware). 10 ms is what pico-sdk's
                        // `rom_reset_usb_boot` passes. With
                        // NO_RETURN_ON_SUCCESS this returns only on failure
                        // (non-zero bootrom error code).
                        if embassy_rp::rom_data::reboot(0x0102, 10, 0, 0) != 0 {
                            // A failed BOOTSEL reboot is deliberately not fatal:
                            // keep serving requests in the current state rather
                            // than resetting or hanging. The host sees the ack
                            // but no BOOTSEL drive and can retry.
                        }
                    }
                }
                Some(Event::TooLong) => {
                    write_framed(tx, TOO_LONG_RESPONSE).await?;
                }
                None => {}
            }
        }
        packet.zeroize();
    }
}

/// DTR as last seen. Linux and most terminal stacks drop DTR when the last
/// process closes the tty, so a falling edge marks the end of one opener.
/// Hosts that never assert DTR never produce an edge and are served as before.
struct PortState {
    dtr: bool,
    /// Set from a falling edge until DTR rises again: nobody has the port open.
    closed: bool,
}

impl PortState {
    fn new(dtr: bool) -> Self {
        Self { dtr, closed: false }
    }

    /// Record the current DTR level; true on a falling edge.
    fn update(&mut self, dtr: bool) -> bool {
        let fell = self.dtr && !dtr;
        if fell {
            self.closed = true;
        }
        if dtr {
            self.closed = false;
        }
        self.dtr = dtr;
        fell
    }
}

/// The opener closed the port: relock, so the next opener does not inherit
/// its unlock, and forget any half-received line. The session keeps running:
/// the host may reopen the port. In dev mode there is nothing to relock;
/// `relock_on_transport_reset` only drops a pending bootloader reboot there.
async fn end_opener(
    asm: &mut LineAssembler,
    hsm: &mut Hsm<TrngEntropy<'_>, EmbassyClock, EmbassyFlash<'_>>,
    led: &mut StatusLed<'_>,
) {
    *asm = LineAssembler::new();
    hsm.relock_on_transport_reset();
    led.set_state(hsm.state()).await;
}

/// Write `resp` followed by a newline, in <=64-byte USB packets.
async fn write_framed<'d>(
    class: &mut Sender<'d, Driver<'d, USB>>,
    resp: &[u8],
) -> Result<(), EndpointError> {
    let mut buf = [0u8; PACKET];
    let mut idx = 0;
    for &b in resp.iter().chain(core::iter::once(&b'\n')) {
        buf[idx] = b;
        idx += 1;
        if idx == PACKET {
            write_packet_timeout(class, &buf).await?;
            idx = 0;
        }
    }
    if idx > 0 {
        write_packet_timeout(class, &buf[..idx]).await?;
    }
    Ok(())
}

/// Longest a single IN packet may stay unacknowledged before the host is
/// considered stalled.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// `write_packet` with a deadline. A host that stops reading would otherwise
/// block the device forever in whatever state (possibly unlocked) it is in. On
/// timeout this returns `EndpointError::Disabled` ("endpoint not usable"), so
/// the session ends and the end-of-session relock runs. Cancelling the write
/// is safe: the embassy-rp IN endpoint `write` only touches the hardware
/// buffer after its wait completes, and the session is torn down afterwards.
async fn write_packet_timeout<'d>(
    class: &mut Sender<'d, Driver<'d, USB>>,
    data: &[u8],
) -> Result<(), EndpointError> {
    match with_timeout(WRITE_TIMEOUT, class.write_packet(data)).await {
        Ok(r) => r,
        Err(_) => Err(EndpointError::Disabled),
    }
}
