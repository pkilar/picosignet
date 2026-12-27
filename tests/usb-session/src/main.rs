//! Runs the firmware's real usb.rs on the host: real embassy-usb and CDC-ACM
//! class, mock USB controller, hsm-core over the in-memory HAL.
//!
//! One scenario per process (usb.rs keeps process-wide statics): the scenario
//! name is the only argument, a panic is a failure. `run.sh` runs them all.
#![allow(dead_code, unused_imports)]
extern crate alloc;

use embassy_rp::host::with;
use embassy_usb_driver::Event;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

mod entropy_hal {
    use hsm_core::hal::{EntropySource, HalError};
    pub struct TrngEntropy<'d>(hsm_core::testhal::MockEntropy, std::marker::PhantomData<&'d ()>);
    impl TrngEntropy<'_> {
        pub fn new(_t: embassy_rp::trng::Trng) -> Self {
            TrngEntropy(hsm_core::testhal::MockEntropy::new(7), Default::default())
        }
        pub fn config() {}
    }
    impl EntropySource for TrngEntropy<'_> {
        fn fill_raw(&mut self, b: &mut [u8]) -> Result<(), HalError> {
            embassy_rp::host::with(|h| h.entropy_calls += 1);
            self.0.fill_raw(b)
        }
    }
    pub fn boot_noise() -> [u8; 16] { [0; 16] }
}
mod flash_hal {
    use hsm_core::hal::*;
    use zeroize::Zeroizing;
    pub struct EmbassyFlash<'d>(hsm_core::testhal::MockFlash, std::marker::PhantomData<&'d ()>);
    impl EmbassyFlash<'_> {
        pub fn new(_f: embassy_rp::peripherals::FLASH, _s: Result<Zeroizing<[u8; 32]>, HalError>) -> Self {
            EmbassyFlash(hsm_core::testhal::MockFlash::new(), Default::default())
        }
    }
    impl FlashStore for EmbassyFlash<'_> {
        fn read(&mut self, r: Region, b: &mut [u8]) -> Result<(), HalError> { self.0.read(r, b) }
        fn erase(&mut self, r: Region) -> Result<(), HalError> { self.0.erase(r) }
        fn program(&mut self, r: Region, o: usize, p: &[u8]) -> Result<(), HalError> { self.0.program(r, o, p) }
        fn unique_id(&self) -> [u8; 8] { self.0.unique_id() }
        fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, HalError> { self.0.device_secret() }
    }
}
mod led {
    use hsm_core::state::DeviceState;
    pub struct StatusLed<'d>(std::marker::PhantomData<&'d ()>);
    impl StatusLed<'_> {
        pub fn new(_w: embassy_rp::pio_programs::ws2812::PioWs2812) -> Self { StatusLed(Default::default()) }
        pub async fn set_state(&mut self, s: DeviceState) {
            embassy_rp::host::with(|h| h.led.push(format!("{s:?}")));
            embassy_futures::yield_now().await;
        }
        pub async fn busy(&mut self) { embassy_futures::yield_now().await; }
    }
}
mod otp_secret {
    pub fn load_or_provision<E>(_e: &mut E) -> Result<zeroize::Zeroizing<[u8; 32]>, hsm_core::hal::HalError> {
        Ok(zeroize::Zeroizing::new([1; 32]))
    }
    pub fn lock_slots() {}
}
mod security {
    pub fn arm_glitch_detectors() -> bool { true }
    pub fn secure_boot_enabled() -> bool { false }
    pub fn last_reset_was_glitch() -> bool { false }
}
mod time_hal {
    pub struct EmbassyClock;
    impl hsm_core::hal::Monotonic for EmbassyClock {
        fn now_micros(&self) -> u64 { embassy_time::NOW_US.with(std::cell::Cell::get) }
        fn delay_ms(&mut self, _ms: u32) {}
    }
}
mod scrub {
    pub fn scrub_and_reboot_to_bootsel() -> ! {
        std::panic::panic_any("SCRUB")
    }
}
/// Called just before each request is processed, with no await in between.
pub(crate) fn heap_free() -> usize {
    let hook = with(|h| h.on_request.take());
    if let Some(f) = hook {
        f();
    }
    1000
}

#[path = "../../../hsm-fw/src/usb.rs"]
mod usb;

struct Dev {
    fut: Pin<Box<dyn Future<Output = ()>>>,
    rebooted: bool,
}

impl Dev {
    fn new() -> Self {
        use embassy_rp::peripherals::*;
        let p = embassy_rp::Peripherals {
            PIN_15: PIN_15,
            PIN_16: PIN_16,
            PIN_22: PIN_22,
            DMA_CH0: DMA_CH0,
            USB: USB,
            PIO0: PIO0,
            TRNG: TRNG,
            FLASH: FLASH,
        };
        let mut d = Dev { fut: Box::pin(usb::run(embassy_executor::Spawner, p)), rebooted: false };
        with(|h| h.reading = true);
        d.run(10);
        with(|h| {
            h.bus_events.push_back(Event::PowerDetected);
            h.bus_events.push_back(Event::Reset);
            h.setups.push_back([0x00, 9, 1, 0, 0, 0, 0, 0]);
        });
        d.run(10);
        assert!(with(|h| h.enabled), "not configured");
        d
    }
    /// Advance virtual time.
    fn run(&mut self, ms: u64) {
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..ms {
            for _ in 0..12 {
                if self.rebooted {
                    return;
                }
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.fut.as_mut().poll(&mut cx)));
                match r {
                    Ok(Poll::Pending) => {}
                    Ok(Poll::Ready(())) => panic!("run returned"),
                    Err(e) if e.downcast_ref::<&str>() == Some(&"SCRUB") => self.rebooted = true,
                    Err(e) => std::panic::resume_unwind(e),
                }
            }
            with(|h| {
                if h.reading {
                    if let Some(p) = h.in_armed.take() {
                        h.in_lens.push(p.len());
                        h.rx.extend(p);
                    }
                }
                h.now_us += 1000;
                embassy_time::NOW_US.with(|n| n.set(h.now_us));
            });
        }
    }
    fn send(&mut self, s: &str) {
        with(|h| {
            for c in s.as_bytes().chunks(64) {
                h.out.push_back(c.to_vec());
            }
        });
    }
    /// Send one request line and return what came back.
    fn req(&mut self, s: &str) -> String {
        self.take_rx();
        self.send(&format!("{s}\n"));
        self.run(60);
        self.take_rx()
    }
    fn take_rx(&mut self) -> String {
        String::from_utf8(with(|h| std::mem::take(&mut h.rx))).unwrap()
    }
    fn led(&self) -> String {
        with(|h| h.led.last().cloned().unwrap_or_default())
    }
}

fn dtr(on: bool) {
    with(|h| h.setups.push_back([0x21, 0x22, if on { 3 } else { 0 }, 0, 0, 0, 0, 0]));
}
fn bus(e: Event) {
    with(|h| h.bus_events.push_back(e));
}
fn deconfigure() {
    with(|h| h.setups.push_back([0x00, 9, 0, 0, 0, 0, 0, 0]));
}
fn configure() {
    with(|h| h.setups.push_back([0x00, 9, 1, 0, 0, 0, 0, 0]));
}
fn reopen_during_next_request() {
    with(|h| h.on_request = Some(Box::new(|| { dtr(false); dtr(true); })));
}

const PIN: &str = "correct-horse-battery";
const STATUS: &str = r#"{"hsm":{"status":{}}}"#;

fn unlock_line() -> String {
    format!(r#"{{"hsm":{{"unlock":{{"pin":"{PIN}"}}}}}}"#)
}
/// A production device, initialised, unlocked, with the port open.
fn unlocked() -> Dev {
    let mut d = Dev::new();
    dtr(true);
    d.run(5);
    let r = d.req(&format!(r#"{{"hsm":{{"init":{{"mode":"prod","pin":"{PIN}"}}}}}}"#));
    assert!(r.contains("\"ok\":true"), "init: {r}");
    let r = d.req(&unlock_line());
    assert!(r.contains("\"ok\":true"), "unlock: {r}");
    assert_eq!(d.led(), "ProdReady");
    d
}
fn state(d: &mut Dev) -> String {
    let r = d.req(STATUS);
    assert!(r.ends_with('\n'), "no status: {r:?}");
    let v: serde_json::Value = serde_json::from_str(r.trim_end()).unwrap_or_else(|e| panic!("bad status {r:?}: {e}"));
    v["hsm"]["status"]["state"].as_str().unwrap().to_string()
}

fn scenario(name: &str) {
    match name {
        // ---- legitimate flows
        "pos_unlock_status" => {
            let mut d = unlocked();
            assert_eq!(state(&mut d), "prodReady");
        }
        "pos_pipelined_lines" => {
            let mut d = unlocked();
            d.take_rx();
            d.send("{\"ping\":{}}\n{\"ping\":{}}\n");
            d.run(60);
            let r = d.take_rx();
            assert_eq!(r.lines().count(), 2, "{r}");
        }
        "pos_never_asserts_dtr" => {
            let mut d = Dev::new();
            // An explicit clear, then a bus reset: neither shuts such a host out.
            dtr(false);
            d.run(5);
            assert_eq!(state(&mut d), "uninitialized");
            bus(Event::Reset);
            d.run(5);
            configure();
            d.run(5);
            assert_eq!(state(&mut d), "uninitialized");
        }
        "pos_reboot" => {
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            let r = d.req(r#"{"hsm":{"rebootBootloader":{}}}"#);
            assert!(r.contains("\"ok\":true"), "{r}");
            d.run(200);
            let rom = with(|h| h.rom_reboots);
            assert!(d.rebooted || rom == 1, "no reboot");
        }
        "pos_slow_host_long_reply" => {
            let mut d = unlocked();
            d.take_rx();
            with(|h| h.reading = false);
            d.send(&format!("{STATUS}\n"));
            d.run(1500);
            with(|h| h.reading = true);
            d.run(100);
            let r = d.take_rx();
            assert!(r.ends_with('\n') && r.len() > 128, "{r}");
            assert_eq!(state(&mut d), "prodReady");
        }
        // ---- close/reopen
        "reopen_without_close" => {
            let mut d = unlocked();
            // A second open: the close before it was never sent.
            dtr(true);
            d.run(10);
            assert_eq!(d.led(), "ProdLocked");
            assert_eq!(state(&mut d), "prodLocked");
        }
        "reopen_without_close_during_request" => {
            let mut d = unlocked();
            with(|h| h.on_request = Some(Box::new(|| dtr(true))));
            let r = d.req(STATUS);
            assert_eq!(r, "", "reply reached the next opener");
            assert_eq!(state(&mut d), "prodLocked");
        }
        "rts_change_keeps_session" => {
            let mut d = unlocked();
            with(|h| h.setups.push_back([0x21, 0x22, 1, 0, 0, 0, 0, 0]));
            d.run(10);
            assert_eq!(state(&mut d), "prodReady");
            with(|h| h.setups.push_back([0x21, 0x22, 3, 0, 0, 0, 0, 0]));
            d.run(10);
            assert_eq!(state(&mut d), "prodReady");
        }
        "full_last_packet_ends_with_empty_packet" => {
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            // An unknown key is echoed in the error, so its length sets the reply's.
            let probe = d.req(r#"{"a":1}"#);
            assert!(probe.contains("unknown field"), "{probe}");
            let pad = (64 - probe.len() % 64) % 64;
            let name = "a".repeat(1 + pad);
            with(|h| h.in_lens.clear());
            let r = d.req(&format!(r#"{{"{name}":1}}"#));
            assert_eq!(r.len() % 64, 0, "{}", r.len());
            let lens = with(|h| h.in_lens.clone());
            assert_eq!(lens.last(), Some(&0), "{lens:?}");
            // A reply that ends on a short packet gets none.
            with(|h| h.in_lens.clear());
            let r = d.req(r#"{"a":1}"#);
            assert_ne!(r.len() % 64, 0);
            assert!(!with(|h| h.in_lens.clone()).contains(&0));
        }
        "idle_close_reopen" => {
            let mut d = unlocked();
            dtr(false);
            dtr(true);
            d.run(10);
            assert_eq!(d.led(), "ProdLocked");
            assert_eq!(state(&mut d), "prodLocked");
        }
        "reopen_during_status" => {
            let mut d = unlocked();
            reopen_during_next_request();
            let r = d.req(STATUS);
            assert_eq!(r, "", "reply reached the next opener");
            assert_eq!(state(&mut d), "prodLocked");
        }
        "reopen_during_unlock" => {
            let mut d = unlocked();
            let r = d.req(r#"{"hsm":{"lock":{}}}"#);
            assert!(r.contains("\"ok\":true"), "{r}");
            reopen_during_next_request();
            let r = d.req(&unlock_line());
            assert_eq!(r, "", "reply reached the next opener");
            assert_eq!(state(&mut d), "prodLocked");
        }
        "close_during_request" => {
            let mut d = unlocked();
            with(|h| h.on_request = Some(Box::new(|| dtr(false))));
            let r = d.req(STATUS);
            assert_eq!(r, "");
            assert_eq!(d.led(), "ProdLocked");
        }
        "reopen_during_blocked_reply" => {
            let mut d = unlocked();
            d.take_rx();
            with(|h| h.reading = false);
            d.send(&format!("{STATUS}\n"));
            d.run(50);
            dtr(false);
            dtr(true);
            d.run(10);
            assert_eq!(d.led(), "ProdLocked", "not relocked while blocked");
            with(|h| h.reading = true);
            d.run(50);
            let r = d.take_rx();
            // At most the packet already queued in the endpoint.
            assert!(r.len() <= 64, "rest of the reply was sent: {} bytes", r.len());
            let r = d.req(STATUS);
            assert!(r.contains("\"state\":\"prodLocked\""), "{r}");
        }
        "close_between_packets" => {
            // Every point at which the close can fall within a long reply.
            for at_bytes in [1usize, 64, 128, 192] {
                let mut d_rx = 0;
                let mut d = if at_bytes == 1 { unlocked() } else { return_dev() };
                let r = d.req(&unlock_line());
                assert!(r.contains("\"ok\":true"), "{r}");
                d.take_rx();
                with(|h| h.reading = false);
                d.send(&format!("{STATUS}\n"));
                while d_rx < at_bytes {
                    d.run(10);
                    d_rx += with(|h| h.in_armed.take().map(|p| { let n = p.len(); h.rx.extend(p); n }).unwrap_or(0));
                    d.run(1);
                }
                dtr(false);
                dtr(true);
                d.run(10);
                assert_eq!(d.led(), "ProdLocked", "at {at_bytes}");
                with(|h| h.reading = true);
                d.run(50);
                let total = d.take_rx().len();
                assert!(total <= d_rx + 64 && !(total > 0 && with(|h| h.in_armed.is_some())), "at {at_bytes}: {total} after {d_rx}");
                assert_eq!(state(&mut d), "prodLocked");
                KEEP.with(|k| *k.borrow_mut() = Some(d));
            }
        }
        "stale_queued_unlock" => {
            // The old opener queued an unlock behind its request, then went away.
            let mut d = unlocked();
            d.take_rx();
            let line = format!("{}\n", unlock_line());
            with(|h| h.on_request = Some(Box::new(move || {
                with(|h| h.out.push_back(line.into_bytes()));
                dtr(false);
                dtr(true);
            })));
            d.send(&format!("{STATUS}\n"));
            d.run(100);
            assert_eq!(state(&mut d), "prodLocked");
            assert_eq!(d.led(), "ProdLocked");
        }
        "bytes_after_close" => {
            let mut d = unlocked();
            dtr(false);
            d.run(10);
            d.send(&format!("{}\n", unlock_line()));
            d.run(60);
            assert_eq!(d.led(), "ProdLocked");
            dtr(true);
            d.run(10);
            assert_eq!(state(&mut d), "prodLocked");
        }
        "write_timeout_then_resume" => {
            let mut d = unlocked();
            d.take_rx();
            with(|h| h.reading = false);
            d.send(&format!("{STATUS}\n"));
            d.run(2500);
            assert_eq!(d.led(), "ProdLocked");
            with(|h| h.reading = true);
            d.run(20);
            d.take_rx();
            assert_eq!(state(&mut d), "prodLocked");
        }
        // ---- bus events
        "suspend_idle" | "deconfigure_idle" | "reset_idle" => {
            let mut d = unlocked();
            d.send("{\"ping\":");
            d.run(10);
            match name {
                "suspend_idle" => bus(Event::Suspend),
                "deconfigure_idle" => deconfigure(),
                _ => bus(Event::Reset),
            }
            d.run(10);
            assert_eq!(d.led(), "ProdLocked", "not relocked at once");
            match name {
                "suspend_idle" => bus(Event::Resume),
                "deconfigure_idle" => configure(),
                // A reset is followed by a fresh open.
                _ => {
                    configure();
                    d.run(5);
                    dtr(true);
                }
            }
            d.run(10);
            // The half line must be gone: the next line stands on its own.
            let r = d.req("{\"ping\":{}}");
            assert!(!r.contains("error"), "half line kept: {r}");
            assert_eq!(state(&mut d), "prodLocked");
        }
        "suspend_during_request" => {
            let mut d = unlocked();
            with(|h| h.on_request = Some(Box::new(|| bus(Event::Suspend))));
            let r = d.req(STATUS);
            assert_eq!(r, "");
            assert_eq!(d.led(), "ProdLocked");
        }
        // ---- reboot
        "reboot_close_during_request" => {
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            reopen_during_next_request();
            let r = d.req(r#"{"hsm":{"rebootBootloader":{}}}"#);
            d.run(200);
            assert!(!d.rebooted && with(|h| h.rom_reboots) == 0, "rebooted for an opener that left");
            assert_eq!(r, "");
            assert_eq!(state(&mut d), "uninitialized");
            assert!(!d.rebooted);
        }
        "reboot_close_while_ack_blocked" => {
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            d.take_rx();
            with(|h| h.reading = false);
            // The ping reply occupies the endpoint, so the ack has to wait.
            d.send("{\"ping\":{}}\n");
            d.run(20);
            d.send("{\"hsm\":{\"rebootBootloader\":{}}}\n");
            d.run(20);
            dtr(false);
            dtr(true);
            d.run(10);
            with(|h| h.reading = true);
            d.run(200);
            assert!(!d.rebooted && with(|h| h.rom_reboots) == 0, "rebooted for an opener that left");
            d.take_rx();
            assert_eq!(state(&mut d), "uninitialized");
        }
        "reboot_ack_times_out" => {
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            with(|h| h.reading = false);
            d.send("{\"ping\":{}}\n");
            d.run(20);
            d.send("{\"hsm\":{\"rebootBootloader\":{}}}\n");
            d.run(2500);
            with(|h| h.reading = true);
            d.run(200);
            assert!(!d.rebooted && with(|h| h.rom_reboots) == 0);
            d.take_rx();
            assert_eq!(state(&mut d), "uninitialized");
            assert!(!d.rebooted);
        }
        // ---- attempts against the fix
        "reopen_behind_other_requests" | "reopen_behind_many_requests" => {
            let ahead = if name.contains("many") { 25 } else { 3 };
            let mut d = unlocked();
            d.req(r#"{"hsm":{"lock":{}}}"#);
            with(|h| h.on_request = Some(Box::new(move || {
                for _ in 0..ahead {
                    // SET_LINE_CODING with no data: one round trip each.
                    with(|h| h.setups.push_back([0x21, 0x20, 0, 0, 0, 0, 0, 0]));
                }
                dtr(false);
                dtr(true);
            })));
            let r = d.req(&unlock_line());
            println!("  {name}: {} reply bytes reached the next opener", r.len());
            if ahead == 3 {
                assert_eq!(r, "");
            }
            assert_eq!(state(&mut d), "prodLocked");
        }
        "new_opener_writes_early" => {
            let mut d = unlocked();
            with(|h| h.on_request = Some(Box::new(|| {
                dtr(false);
                dtr(true);
                with(|h| h.out.push_back(b"{\"ping\":{}}\n".to_vec()));
            })));
            let r = d.req(STATUS);
            println!("  new_opener_writes_early got {r:?}");
            assert!(!r.contains("\"state\""), "old reply leaked: {r}");
            assert_eq!(state(&mut d), "prodLocked");
        }
        "suspend_during_blocked_reply" => {
            let mut d = unlocked();
            d.take_rx();
            with(|h| h.reading = false);
            d.send(&format!("{STATUS}\n"));
            d.run(50);
            bus(Event::Suspend);
            d.run(10);
            assert_eq!(d.led(), "ProdLocked", "not relocked while blocked");
            bus(Event::Resume);
            with(|h| h.reading = true);
            d.run(50);
            assert!(d.take_rx().len() <= 64);
            assert_eq!(state(&mut d), "prodLocked");
        }
        "too_long_line" => {
            let mut d = unlocked();
            let r = d.req(&"a".repeat(17000));
            assert!(r.contains("too large"), "{r}");
            assert_eq!(state(&mut d), "prodReady");
            // With the port lost while the reply waits, it is dropped too.
            with(|h| h.reading = false);
            d.send("{\"ping\":{}}\n");
            d.run(20);
            d.send(&format!("{}\n", "a".repeat(17000)));
            d.run(60);
            dtr(false);
            dtr(true);
            d.run(10);
            assert_eq!(d.led(), "ProdLocked");
            with(|h| h.reading = true);
            d.run(50);
            assert!(!d.take_rx().contains("too large"));
        }
        "reboot_close_after_ack" => {
            // The client closes as soon as it has the ack: it still reboots.
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            d.send("{\"hsm\":{\"rebootBootloader\":{}}}\n");
            d.run(15);
            assert!(d.take_rx().contains("\"ok\":true"));
            dtr(false);
            d.run(200);
            assert!(d.rebooted || with(|h| h.rom_reboots) == 1, "legitimate reboot lost");
        }
        "dev_reboot_close_keeps_key" => {
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            d.req(r#"{"hsm":{"init":{"mode":"dev"}}}"#);
            d.req(r#"{"hsm":{"generateKey":{}}}"#);
            reopen_during_next_request();
            d.req(r#"{"hsm":{"rebootBootloader":{}}}"#);
            d.run(200);
            assert!(!d.rebooted && with(|h| h.rom_reboots) == 0);
            let r = d.req(r#"{"hsm":{"getPublicKey":{}}}"#);
            assert!(r.contains("publicKey"), "{r}");
        }
        // ---- reseed
        "periodic_reseed" => {
            let mut d = Dev::new();
            dtr(true);
            d.run(5);
            let ok = |r: String| assert!(!r.contains("\"error\""), "{r}");
            ok(d.req(r#"{"hsm":{"init":{"mode":"dev"}}}"#));
            ok(d.req(r#"{"hsm":{"generateKey":{}}}"#));
            ok(d.req(r#"{"hsm":{"setTime":{"unixSeconds":1800000000}}}"#));
            let r = d.req(r#"{"hsm":{"getPublicKey":{}}}"#);
            let v: serde_json::Value = serde_json::from_str(r.trim_end()).unwrap();
            let key = v["hsm"]["getPublicKey"]["publicKey"].as_str().unwrap_or_else(|| panic!("no key: {r}")).to_string();
            let sign = format!(r#"{{"signSshKey":{{"ssh_key":"{key}","key_id":"k","principals":["a"],"validity":"1h"}}}}"#);
            let before = with(|h| h.entropy_calls);
            for _ in 0..80 {
                let r = d.req(&sign);
                assert!(r.contains("signed_key"), "{r}");
            }
            let after = with(|h| h.entropy_calls);
            assert!(after > before, "no reseed in 80 signatures");
        }
        _ => panic!("unknown scenario {name}"),
    }
}

thread_local!(static KEEP: std::cell::RefCell<Option<Dev>> = const { std::cell::RefCell::new(None) });
fn return_dev() -> Dev {
    let mut d = KEEP.with(|k| k.borrow_mut().take()).unwrap();
    d.take_rx();
    d
}

fn main() {
    let name = std::env::args().nth(1).expect("scenario");
    std::panic::set_hook(Box::new(|i| {
        let m = i.payload().downcast_ref::<&str>().map(|s| s.to_string())
            .or_else(|| i.payload().downcast_ref::<String>().cloned()).unwrap_or_default();
        if m != "SCRUB" {
            println!("  panic: {m} ({})", i.location().map(|l| l.line()).unwrap_or(0));
        }
    }));
    scenario(&name);
}
