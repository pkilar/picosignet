//! Host simulator for PicoSignet.
//!
//! Wires `hsm-core` to the in-memory mock HAL and pumps newline-delimited JSON
//! between stdin and stdout, framed exactly as the firmware frames USB CDC-ACM
//! input: raw bytes through the same [`LineAssembler`], so blank lines,
//! invalid UTF-8 and over-long lines get the firmware's answers. Used by the
//! differential test suite and for local protocol experiments.
//!
//! Flags:
//!   --deterministic-rng <hex>   seed the entropy source for reproducible runs
//!   --fixed-time <unix-seconds> pre-set the clock (skip an explicit hsm.setTime)
//!   --state-file <path>         load the flash image at start, save it at exit
//!   --physical-recovery         boot as if the recovery strap were held

use std::io::{self, Read, Write};
use std::process::ExitCode;

use hsm_core::dispatch::Hsm;
use hsm_core::lineio::{Event, LineAssembler, TOO_LONG_RESPONSE};
use hsm_core::testhal::{MockClock, MockEntropy, MockFlash};

/// Default entropy seed so the simulator is reproducible unless overridden.
const DEFAULT_SEED: u64 = 0x7573_6268_736d_0042;

struct Args {
    seed: u64,
    fixed_time: Option<i64>,
    state_file: Option<String>,
    physical_recovery: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut seed = DEFAULT_SEED;
    let mut fixed_time = None;
    let mut state_file = None;
    let mut physical_recovery = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--deterministic-rng" => {
                let hex = it.next().ok_or("--deterministic-rng needs a value")?;
                seed = fold_hex_seed(&hex);
            }
            "--fixed-time" => {
                let v = it.next().ok_or("--fixed-time needs a value")?;
                fixed_time = Some(v.parse().map_err(|_| "invalid --fixed-time")?);
            }
            "--state-file" => {
                state_file = Some(it.next().ok_or("--state-file needs a value")?);
            }
            "--physical-recovery" => physical_recovery = true,
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(Args {
        seed,
        fixed_time,
        state_file,
        physical_recovery,
    })
}

/// Fold an arbitrary-length hex string into a u64 seed for the mock entropy.
fn fold_hex_seed(hex: &str) -> u64 {
    let mut acc: u64 = 0xcbf29ce484222325; // FNV-1a offset basis
    for b in hex.bytes() {
        acc ^= b as u64;
        acc = acc.wrapping_mul(0x100000001b3);
    }
    acc
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("hsm-sim: {e}");
            return ExitCode::from(2);
        }
    };

    let mut flash = MockFlash::new();
    if let Some(path) = &args.state_file {
        match std::fs::read(path) {
            // A state file that is not a flash image must not boot as a
            // blank device.
            Ok(data) => {
                if !flash.restore(&data) {
                    eprintln!(
                        "hsm-sim: {path:?} is not a flash image ({} bytes)",
                        data.len()
                    );
                    return ExitCode::from(2);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("hsm-sim: reading {path:?}: {e}");
                return ExitCode::from(2);
            }
        }
    }

    // Drive the device over a borrowed flash so we can snapshot it after the
    // Hsm is dropped (the `&mut T: FlashStore` impl makes this work).
    let served = {
        let mut hsm = Hsm::boot(MockEntropy::new(args.seed), MockClock::new(), &mut flash);

        // Latched at boot, as the firmware does, before any request.
        hsm.set_physical_recovery_authorized(args.physical_recovery);

        if let Some(t) = args.fixed_time {
            let line = format!(r#"{{"hsm":{{"setTime":{{"unixSeconds":{t}}}}}}}"#);
            let resp = hsm.process_line(line.as_bytes());
            if !is_success(&resp) {
                eprintln!(
                    "hsm-sim: --fixed-time {t} was refused: {}",
                    String::from_utf8_lossy(&resp).escape_debug()
                );
                return ExitCode::from(2);
            }
        }

        serve(&mut hsm)
    };

    if let Some(path) = &args.state_file {
        if let Err(e) = std::fs::write(path, flash.snapshot()) {
            eprintln!("hsm-sim: saving {path:?}: {e}");
            return ExitCode::FAILURE;
        }
    }

    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hsm-sim: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Answer stdin lines on stdout until EOF. A closed stdout also ends the
/// session normally (the client went away); a read error is reported.
fn serve<F: hsm_core::hal::FlashStore>(hsm: &mut Hsm<MockEntropy, MockClock, F>) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut asm = LineAssembler::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io::Error::new(e.kind(), format!("reading stdin: {e}"))),
        };
        for &b in &buf[..n] {
            let resp = match asm.push(b) {
                Some(Event::Line(line)) => hsm.process_line(&line),
                Some(Event::TooLong) => TOO_LONG_RESPONSE.to_vec(),
                None => continue,
            };
            if out
                .write_all(&resp)
                .and_then(|()| out.write_all(b"\n"))
                .and_then(|()| out.flush())
                .is_err()
            {
                return Ok(());
            }
        }
    }
}

/// Whether a response carries no error, at the top level or under `hsm`.
fn is_success(resp: &[u8]) -> bool {
    match serde_json::from_slice::<serde_json::Value>(resp) {
        Ok(v) => v["error"].is_null() && v["hsm"]["error"].is_null(),
        Err(_) => false,
    }
}
