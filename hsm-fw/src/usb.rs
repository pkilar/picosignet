//! USB CDC-ACM transport: enumerate as a serial port and pump
//! newline-delimited JSON to the `hsm-core` dispatcher, while driving the
//! on-board WS2812 status LED from the device state.

use core::future::ready;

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
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{with_timeout, Duration, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, Receiver, Sender, State};
use embassy_usb::control::{OutResponse, Recipient, Request, RequestType};
use embassy_usb::driver::EndpointError;
use embassy_usb::{Builder, Config};
use static_cell::StaticCell;
use zeroize::{Zeroize, Zeroizing};

use hsm_core::dispatch::Hsm;
use hsm_core::lineio::{Event, LineAssembler, TOO_LONG_RESPONSE};
use hsm_core::port::PortLatch;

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

/// When the current opener lost the port: DTR cleared, the port opened again
/// over it, or a bus event. Written by [`PortHandler`], consumed only by
/// [`end_opener`].
static PORT: PortLatch = PortLatch::new();

/// Wakes the session after [`PORT`] latched a drop. The latch is the record;
/// this only ends a wait.
static PORT_WAKE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// CDC PSTN request carrying DTR in bit 0 of `wValue`.
const SET_CONTROL_LINE_STATE: u8 = 0x22;

/// `embassy_usb::Handler` that only observes what ends a host's use of the
/// port, as it happens. Registered in [`run`] ahead of the CDC-ACM class:
/// control requests are offered to handlers in registration order until one
/// answers, and the class answers this one.
///
/// The bus events matter in their own right: a suspend, or the
/// SET_CONFIGURATION(0) a VM detach or driver unbind sends, clears no DTR, and
/// embassy-rp's endpoint `read` never fails for them.
struct PortHandler;

impl PortHandler {
    fn bus_event(&mut self) {
        PORT.bus_event();
        PORT_WAKE.signal(());
    }
}

impl embassy_usb::Handler for PortHandler {
    fn control_out(&mut self, req: Request, _data: &[u8]) -> Option<OutResponse> {
        // Whatever the interface index: a stray one can only cause a relock.
        if req.request_type == RequestType::Class
            && req.recipient == Recipient::Interface
            && req.request == SET_CONTROL_LINE_STATE
        {
            // wValue: bit 0 is DTR, bit 1 is RTS.
            PORT.line_state(req.value & 1 != 0, req.value & 2 != 0);
            if PORT.dropped() {
                PORT_WAKE.signal(());
            }
        }
        // Never answer: the CDC-ACM class handles the request.
        None
    }
    fn reset(&mut self) {
        self.bus_event();
    }
    fn configured(&mut self, configured: bool) {
        if !configured {
            self.bus_event();
        }
    }
    fn enabled(&mut self, enabled: bool) {
        if !enabled {
            self.bus_event();
        }
    }
    fn suspended(&mut self, suspended: bool) {
        if suspended {
            self.bus_event();
        }
    }
}

/// Resolves once a drop is latched; leaves it latched.
async fn port_lost() {
    while !PORT.dropped() {
        PORT_WAKE.wait().await;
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

    // Before the class, so that it sees control requests first.
    static PORT_HANDLER: StaticCell<PortHandler> = StaticCell::new();
    builder.handler(PORT_HANDLER.init(PortHandler));

    let class = CdcAcmClass::new(&mut builder, STATE.init(State::new()), PACKET as u16);
    let (mut tx, mut rx) = class.split();

    let mut usb = builder.build();

    // Status LED: one WS2812 (PIO0/SM0, DMA0). Its data pin is what differs
    // between the supported boards (led.rs).
    #[cfg(not(feature = "board-tenstar-rp2350-usb"))]
    let led_pin = p.PIN_16; // Waveshare RP2350-One
    #[cfg(feature = "board-tenstar-rp2350-usb")]
    let led_pin = p.PIN_22; // Tenstar RP2350-USB
    let Pio {
        mut common, sm0, ..
    } = Pio::new(p.PIO0, Irqs);
    let ws_program = PioWs2812Program::new(&mut common);
    let mut led = StatusLed::new(PioWs2812::new(
        &mut common,
        sm0,
        p.DMA_CH0,
        led_pin,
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
            let _ = session(&mut tx, &mut rx, &mut hsm, &mut led).await;
            // The connection just dropped for some reason (unplug, an I/O error,
            // a write timeout): a production device must not stay unlocked once
            // the host that unlocked it is gone.
            hsm.relock_on_transport_reset();
            led.set_state(hsm.state()).await;
        }
    };

    join(usb_fut, proto_fut).await;
}

/// Time for the USB stack to handle what arrived while a request ran.
/// `process_line` blocks the executor, so a close made meanwhile is still
/// waiting in the controller; this covers several full-speed frames.
const EVENT_SETTLE: Duration = Duration::from_millis(5);

/// Serve one configured connection.
///
/// Whoever loses the port (see [`PORT`]) is ended by [`end_opener`], which
/// relocks, so that nobody inherits an unlock, a half-sent line or the rest of
/// a reply (a packet already queued in the IN endpoint cannot be withdrawn):
///
/// 1. A line is processed only if no drop is latched: it is checked with no
///    await between the check and `process_line`.
/// 2. After `process_line`, pending USB events are handled, and no reply byte
///    is sent if one of them was a drop.
/// 3. A reply is checked against the latch around every packet, and a blocked
///    packet write ends as soon as a drop is latched.
/// 4. While waiting for input a drop ends the opener at once.
/// 5. A requested bootloader reboot is carried out only after the whole reply
///    was handed to the endpoint with no drop latched. Every other way out
///    reaches `relock_on_transport_reset`, which cancels it.
///
/// The session itself keeps running: the host may reopen the port. In dev mode
/// there is nothing to relock; only a pending reboot is cancelled.
async fn session<'c, 't, 'f, 'l>(
    tx: &mut Sender<'c, Driver<'c, USB>>,
    rx: &mut Receiver<'c, Driver<'c, USB>>,
    hsm: &mut Hsm<TrngEntropy<'t>, EmbassyClock, EmbassyFlash<'f>>,
    led: &mut StatusLed<'l>,
) -> Result<(), EndpointError> {
    let mut asm = LineAssembler::new();
    // Packets and lines carry PINs: wiped after use and when the session ends.
    let mut packet = Zeroizing::new([0u8; PACKET]);
    loop {
        // The drop is polled first. Dropping the pending `read_packet` future
        // when it wins cannot lose data: the embassy-rp OUT endpoint `read`
        // is one `poll_fn` that stays Pending until the hardware buffer holds
        // a packet, and everything after it (copying out, re-arming the
        // buffer) is synchronous with no further await.
        let n = match select(port_lost(), rx.read_packet(&mut packet[..])).await {
            Either::First(()) => {
                end_opener(&mut asm, rx, hsm, led).await;
                continue;
            }
            Either::Second(r) => r?,
        };
        // Bytes from an opener that has since closed the port must not become
        // the start of the next opener's line.
        let used = if PORT.closed() { 0 } else { n };
        for &b in &packet[..used] {
            match asm.push(b) {
                Some(Event::Line(line)) => {
                    let line = Zeroizing::new(line);
                    led.busy().await;
                    hsm.set_heap_free(crate::heap_free() as u64);
                    // Invariant 1.
                    if PORT.take_dropped() {
                        end_opener(&mut asm, rx, hsm, led).await;
                        break;
                    }
                    let resp = hsm.process_line(&line);
                    led.set_state(hsm.state()).await;
                    // Invariant 2; `write_framed` does the checking.
                    Timer::after(EVENT_SETTLE).await;
                    if write_framed(tx, &resp).await? == Reply::Dropped {
                        end_opener(&mut asm, rx, hsm, led).await;
                        break;
                    }
                    // Invariant 5: no await since `write_framed` last checked.
                    if hsm.take_reboot_requested() {
                        led.set_state(hsm.state()).await;
                        // Let the ack drain to the host, then wipe SRAM and
                        // reset to BOOTSEL.
                        Timer::after_millis(80).await;
                        crate::scrub::scrub_and_reboot_to_bootsel();
                    }
                    if hsm.drbg_should_reseed() {
                        // A failed reseed leaves the generator as it was and
                        // the draw count high, so the next request retries it.
                        // Key generation reseeds itself and fails closed.
                        let _ = hsm.reseed();
                    }
                }
                Some(Event::TooLong) => {
                    let reply = write_framed(tx, TOO_LONG_RESPONSE).await?;
                    if reply == Reply::Dropped {
                        end_opener(&mut asm, rx, hsm, led).await;
                        break;
                    }
                }
                None => {}
            }
        }
        packet.zeroize();
    }
}

/// The opener lost the port: relock, forget its half-received line and any
/// packet of its still waiting.
async fn end_opener<'c>(
    asm: &mut LineAssembler,
    rx: &mut Receiver<'c, Driver<'c, USB>>,
    hsm: &mut Hsm<TrngEntropy<'_>, EmbassyClock, EmbassyFlash<'_>>,
    led: &mut StatusLed<'_>,
) {
    // No await from here to the LED: handlers run only at an await, so a drop
    // latched later is a new one and ends the next opener.
    PORT.take_dropped();
    hsm.relock_on_transport_reset();
    // Dropping the old assembler wipes it.
    *asm = LineAssembler::new();
    // A packet already in the buffer may be the old opener's. One poll, so this
    // never waits; a new opener that wrote this early has to retry.
    let mut stale = Zeroizing::new([0u8; PACKET]);
    // The bytes are discarded, and an endpoint error shows again on the next
    // read.
    let _ = select(rx.read_packet(&mut stale[..]), ready(())).await;
    led.set_state(hsm.state()).await;
}

/// How [`write_framed`] ended.
#[derive(PartialEq, Eq)]
enum Reply {
    /// Every packet was handed to the endpoint and no drop is latched.
    Sent,
    /// The opener lost the port; the rest of the reply must not be sent.
    Dropped,
}

/// Write `resp` followed by a newline, in <=64-byte USB packets, stopping as
/// soon as the port is lost.
async fn write_framed<'d>(
    class: &mut Sender<'d, Driver<'d, USB>>,
    resp: &[u8],
) -> Result<Reply, EndpointError> {
    let mut buf = [0u8; PACKET];
    let mut idx = 0;
    for &b in resp.iter().chain(core::iter::once(&b'\n')) {
        buf[idx] = b;
        idx += 1;
        if idx == PACKET {
            if send_packet(class, &buf).await? == Reply::Dropped {
                return Ok(Reply::Dropped);
            }
            idx = 0;
        }
    }
    if idx > 0 {
        return send_packet(class, &buf[..idx]).await;
    }
    // The reply ended on a full packet. A bulk transfer ends at a short one, so
    // without an empty packet the host keeps waiting and holds back the tail
    // of the reply until the next one arrives.
    send_packet(class, &[]).await
}

/// One IN packet, not started if a drop is latched, abandoned if one is
/// latched while it waits, and reported as [`Reply::Dropped`] if one is latched
/// by the time it is queued. Abandoning is safe: see [`write_packet_timeout`].
async fn send_packet<'d>(
    class: &mut Sender<'d, Driver<'d, USB>>,
    data: &[u8],
) -> Result<Reply, EndpointError> {
    if let Either::Second(r) = select(port_lost(), write_packet_timeout(class, data)).await {
        r?;
    }
    Ok(if PORT.dropped() {
        Reply::Dropped
    } else {
        Reply::Sent
    })
}

/// Longest a single IN packet may stay unacknowledged before the host is
/// considered stalled.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// `write_packet` with a deadline. A host that stops reading would otherwise
/// block the device forever in whatever state (possibly unlocked) it is in. On
/// timeout this returns `EndpointError::Disabled` ("endpoint not usable"), so
/// the session ends and the end-of-session relock runs. Cancelling the write
/// is safe: the embassy-rp IN endpoint `write` only touches the hardware
/// buffer after its wait completes.
async fn write_packet_timeout<'d>(
    class: &mut Sender<'d, Driver<'d, USB>>,
    data: &[u8],
) -> Result<(), EndpointError> {
    match with_timeout(WRITE_TIMEOUT, class.write_packet(data)).await {
        Ok(r) => r,
        Err(_) => Err(EndpointError::Disabled),
    }
}
