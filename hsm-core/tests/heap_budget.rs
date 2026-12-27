//! Heap and reply-size budget for one request line.
//!
//! The firmware heap is 384 KiB and Argon2id takes 256 KiB of it, so a request
//! that does not derive a PIN key has to be answered within [`BUDGET`], and no
//! reply may be longer than the host's reader can take. A counting allocator
//! measures the peak each `process_line` call adds above what was live before
//! it; `realloc` counts as old and new block both live, which is what a simple
//! allocator does.
//!
//! An integration test because the allocator needs `unsafe`, which the library
//! forbids.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hsm_core::dispatch::Hsm;
use hsm_core::lineio::MAX_LINE;
use hsm_core::proto::MAX_RESPONSE_LEN;
use hsm_core::sshwire::{b64_encode, put_string};
use hsm_core::validate::{MAX_KEY_ID_LEN, MAX_MAP_ENTRIES, MAX_PRINCIPAL_LEN};

// The mock HAL is compiled in from source: the library only exports it with its
// `std` feature, which `cargo test -p hsm-core` does not enable.
extern crate alloc;
use hsm_core::hal;
#[allow(dead_code)]
#[path = "../src/testhal.rs"]
mod testhal;
use testhal::{MockClock, MockEntropy, MockFlash};

/// Most heap one request may add when no PIN key is derived.
const BUDGET: usize = 160 * 1024;
/// Argon2id's memory at the default work factors.
const ARGON: usize = 256 * 1024;
/// Most a request that does derive may add on top of Argon2id.
const BESIDE_ARGON: usize = 64 * 1024;

struct Counting;

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
    /// While not zero, an allocation of this many bytes or more fails: a heap
    /// without room for the Argon2id memory.
    static REFUSE_FROM: Cell<usize> = const { Cell::new(0) };
}

fn refused(size: usize) -> bool {
    let from = REFUSE_FROM.get();
    from != 0 && size >= from
}

fn grow(n: usize) {
    let live = LIVE.get().wrapping_add(n);
    LIVE.set(live);
    // Frees of blocks another thread allocated can take LIVE "below zero".
    if live < usize::MAX / 2 && live > PEAK.get() {
        PEAK.set(live);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if refused(l.size()) {
            return std::ptr::null_mut();
        }
        grow(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.set(LIVE.get().wrapping_sub(l.size()));
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        if refused(new) {
            return std::ptr::null_mut();
        }
        grow(new);
        LIVE.set(LIVE.get().wrapping_sub(l.size()));
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

type Device<'a> = Hsm<MockEntropy, MockClock, &'a mut MockFlash>;

/// Run one line and return the reply and the peak heap the call added.
fn measure(h: &mut Device<'_>, line: &[u8]) -> (Vec<u8>, usize) {
    let idle = LIVE.get();
    PEAK.set(idle);
    let reply = h.process_line(line);
    let peak = PEAK.get() - idle;
    (reply, peak)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Uninitialized,
    DevWithKey,
    ProdLocked,
}

fn image(state: State) -> Vec<u8> {
    let mut flash = MockFlash::new();
    let mut h = Hsm::boot(MockEntropy::new(7), MockClock::new(), &mut flash);
    let setup: &[&str] = match state {
        State::Uninitialized => &[],
        State::DevWithKey => &[
            r#"{"hsm":{"init":{"mode":"dev"}}}"#,
            r#"{"hsm":{"generateKey":{}}}"#,
        ],
        State::ProdLocked => &[r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#],
    };
    for line in setup {
        let reply = String::from_utf8(h.process_line(line.as_bytes())).unwrap();
        assert!(!reply.contains("\"error\""), "{line}: {reply}");
    }
    drop(h);
    flash.snapshot()
}

/// Boot a copy of `image` with the clock set, so signing gets as far as it can.
fn boot<'a>(flash: &'a mut MockFlash, image: &[u8]) -> Device<'a> {
    assert!(flash.restore(image));
    let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), flash);
    h.process_line(br#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
    h
}

/// Repeat `unit` as often as fits into a line made of `head`, it and `tail`.
fn filled(head: &str, unit: &str, tail: &str) -> String {
    let n = (MAX_LINE - head.len() - tail.len()) / unit.len();
    format!("{head}{}{tail}", unit.repeat(n))
}

/// Like [`filled`], with each repetition numbered to keep keys distinct.
fn numbered(head: &str, unit: impl Fn(usize) -> String, tail: &str) -> String {
    let mut line = head.to_string();
    for i in 0.. {
        let next = unit(i);
        if line.len() + next.len() + tail.len() + 1 > MAX_LINE {
            break;
        }
        if i > 0 {
            line.push(',');
        }
        line.push_str(&next);
    }
    line + tail
}

fn user_key() -> String {
    let mut blob = Vec::new();
    put_string(&mut blob, b"ssh-ed25519");
    put_string(&mut blob, &[0x11; 32]);
    format!("ssh-ed25519 {}", b64_encode(&blob))
}

/// A signing request with one member's value replaced, split around the point
/// where `@` stands in that value, so it can be filled to the line limit.
fn sign_around(name: &str, value: &str) -> (String, String) {
    let key = format!("\"{}\"", user_key());
    let members = [
        ("ssh_key", key.as_str()),
        ("key_id", "\"kid\""),
        ("principals", "[\"alice\"]"),
        ("validity", "\"1h\""),
        ("permissions", "{}"),
        ("custom_attributes", "{}"),
        ("critical_options", "{}"),
    ]
    .map(|(n, v)| format!("\"{n}\":{}", if n == name { value } else { v }));
    let line = format!("{{\"signSshKey\":{{{}}}}}", members.join(","));
    let (head, tail) = line.split_once('@').expect("a hole to fill");
    (head.to_string(), tail.to_string())
}

/// Every place a request takes a string, as the text around it (`@`).
const STRING_HOLES: &[&str] = &[
    r#"{"hsm":{"init":{"mode":"@"}}}"#,
    r#"{"hsm":{"init":{"mode":"prod","pin":"@"}}}"#,
    r#"{"hsm":{"init":{"mode":"dev","pin":"@"}}}"#,
    r#"{"hsm":{"generateKey":{"force":true,"pin":"@"}}}"#,
    r#"{"hsm":{"unlock":{"pin":"@"}}}"#,
    r#"{"hsm":{"changePin":{"currentPin":"@","newPin":"replacement"}}}"#,
    r#"{"hsm":{"changePin":{"currentPin":"hunter2pw","newPin":"@"}}}"#,
    r#"{"hsm":{"addEntropy":{"hex":"@"}}}"#,
    r#"{"hsm":{"factoryReset":{"confirm":"@"}}}"#,
    r#"{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"@"}}}"#,
    r#"{"hsm":{"rebootBootloader":{"pin":"@"}}}"#,
    r#"{"loadKeySigner":{"credentials":"@"}}"#,
    r#"{"loadKeySigner":{"credentials":{"Token":"@"}}}"#,
    // Unknown keys, and values under them.
    r#"{"@":1}"#,
    r#"{"x":"@"}"#,
    r#"{"ping":{"@":1}}"#,
    r#"{"loadKeySigner":{"@":1}}"#,
    r#"{"getEnclaveMetrics":{"@":1}}"#,
    r#"{"signSshKey":{"@":1}}"#,
    r#"{"hsm":{"@":{}}}"#,
    r#"{"hsm":{"status":{"@":1}}}"#,
    r#"{"hsm":{"unlock":{"@":1}}}"#,
    r#"{"hsm":{"init":{"@":"x"}}}"#,
];

/// Every place a request takes something other than a string.
const TYPED_HOLES: &[&str] = &[
    r#"{"loadKeySigner":@}"#,
    r#"{"signSshKey":@}"#,
    r#"{"ping":@}"#,
    r#"{"getEnclaveMetrics":@}"#,
    r#"{"hsm":@}"#,
    r#"{"hsm":{"init":@}}"#,
    r#"{"hsm":{"generateKey":@}}"#,
    r#"{"hsm":{"getPublicKey":@}}"#,
    r#"{"hsm":{"unlock":@}}"#,
    r#"{"hsm":{"lock":@}}"#,
    r#"{"hsm":{"setTime":@}}"#,
    r#"{"hsm":{"status":@}}"#,
    r#"{"hsm":{"changePin":@}}"#,
    r#"{"hsm":{"addEntropy":@}}"#,
    r#"{"hsm":{"selfTest":@}}"#,
    r#"{"hsm":{"factoryReset":@}}"#,
    r#"{"hsm":{"rebootBootloader":@}}"#,
    r#"{"hsm":{"init":{"mode":@}}}"#,
    r#"{"hsm":{"init":{"mode":"prod","pin":@}}}"#,
    r#"{"hsm":{"init":{"mode":"dev","maxRetries":@}}}"#,
    r#"{"hsm":{"init":{"mode":"dev","wipeOnLockout":@}}}"#,
    r#"{"hsm":{"generateKey":{"force":@}}}"#,
    r#"{"hsm":{"setTime":{"unixSeconds":@}}}"#,
    r#"{"hsm":{"unlock":{"pin":@}}}"#,
    r#"{"signSshKey":{"ssh_key":@}}"#,
    r#"{"signSshKey":{"key_id":@}}"#,
    r#"{"signSshKey":{"principals":@}}"#,
    r#"{"signSshKey":{"principals":[@]}}"#,
    r#"{"signSshKey":{"validity":@}}"#,
    r#"{"signSshKey":{"permissions":@}}"#,
    r#"{"signSshKey":{"permissions":{"a":@}}}"#,
    r#"{"signSshKey":{"custom_attributes":@}}"#,
    r#"{"signSshKey":{"critical_options":@}}"#,
];

/// Filler as it stands inside a JSON string: two-byte UTF-8 and DEL (both
/// expand when quoted), plain ASCII, JSON escapes and four-byte UTF-8.
const FILLERS: &[&str] = &["\u{e9}", "\u{7f}", "a", "\\t", "\\\"", "\u{1F600}"];

fn hostile_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for hole in STRING_HOLES {
        let (head, tail) = hole.split_once('@').unwrap();
        for unit in FILLERS {
            lines.push(filled(head, unit, tail));
        }
    }
    for hole in TYPED_HOLES {
        let (head, tail) = hole.split_once('@').unwrap();
        for unit in FILLERS {
            lines.push(filled(&format!("{head}\""), unit, &format!("\"{tail}")));
        }
        lines.push(filled(&format!("{head}["), "0,", &format!("0]{tail}")));
        lines.push(filled(
            &format!("{head}["),
            "\"\",",
            &format!("\"\"]{tail}"),
        ));
        lines.push(numbered(
            &format!("{head}{{"),
            |i| format!("\"{i}\":\"\""),
            &format!("}}{tail}"),
        ));
        lines.push(filled(head, "1", tail));
        lines.push(filled(&format!("{head}0."), "1", tail));
        for scalar in ["1", "-1", "1e300", "true", "null"] {
            lines.push(format!("{head}{scalar}{tail}"));
        }
        // Deep nesting, closed and not.
        let half = (MAX_LINE - head.len() - tail.len()) / 2;
        lines.push(format!(
            "{head}{}{}{tail}",
            "[".repeat(half),
            "]".repeat(half)
        ));
        lines.push(filled(head, "[", ""));
        lines.push(filled(head, "{\"a\":", ""));
    }
    lines.push(filled("{\"x\":", "[", ""));

    // Each member of an otherwise valid signing request.
    for name in ["ssh_key", "key_id", "validity"] {
        let (head, tail) = sign_around(name, "\"@\"");
        for unit in FILLERS {
            lines.push(filled(&head, unit, &tail));
        }
    }
    // Keys made of many tokens, lines, or one long comment.
    let (head, tail) = sign_around("ssh_key", "\"@\"");
    for unit in ["a ", "a\\n", "ssh-rsa "] {
        lines.push(filled(&head, unit, &tail));
    }
    lines.push(filled(&format!("{head}{} ", user_key()), "c", &tail));

    // As many principals as fit, and long ones.
    let (head, tail) = sign_around("principals", "[@]");
    lines.push(filled(&head, "\"a\",", &format!("\"a\"{tail}")));
    lines.push(filled(&head, "\"\",", &format!("\"\"{tail}")));
    for unit in FILLERS {
        lines.push(filled(&format!("{head}\""), unit, &format!("\"{tail}")));
    }
    let long = format!("\"{}\"", "p".repeat(MAX_PRINCIPAL_LEN));
    lines.push(numbered(&head, |_| long.clone(), &tail));

    // As many map entries as fit, distinct and repeated, and huge ones.
    for map in ["permissions", "custom_attributes", "critical_options"] {
        let (head, tail) = sign_around(map, "{@}");
        lines.push(numbered(&head, |i| format!("\"{i}\":\"\""), &tail));
        lines.push(numbered(&head, |_| "\"a\":\"b\"".to_string(), &tail));
        for unit in FILLERS {
            lines.push(filled(
                &format!("{head}\""),
                unit,
                &format!("\":\"\"{tail}"),
            ));
            lines.push(filled(
                &format!("{head}\"a\":\""),
                unit,
                &format!("\"{tail}"),
            ));
        }
    }
    // The same long name in two maps (the collision message quotes it).
    let name = "\u{e9}".repeat(64);
    let (head, tail) = sign_around("permissions", &format!("{{\"{name}\":\"@\"}}"));
    let tail = tail.replace(
        "\"custom_attributes\":{}",
        &format!("\"custom_attributes\":{{\"{name}\":\"\"}}"),
    );
    lines.push(filled(&head, "v", &tail));
    lines
}

#[test]
fn hostile_lines_stay_within_the_heap_and_reply_budgets() {
    let lines = hostile_lines();
    assert!(lines.len() > 700, "{}", lines.len());
    let (mut worst_peak, mut longest_error) = (0, 0);
    for state in [State::Uninitialized, State::DevWithKey, State::ProdLocked] {
        let image = image(state);
        for line in &lines {
            assert!(line.len() <= MAX_LINE, "{}", line.len());
            let mut flash = MockFlash::new();
            let mut h = boot(&mut flash, &image);
            let (reply, peak) = measure(&mut h, line.as_bytes());

            let shown: String = line.chars().take(90).collect();
            let what = format!("{state:?}, {} bytes, {shown:?}", line.len());
            // Only these can reach Argon2id.
            let derives = match state {
                State::Uninitialized => line.contains(r#""mode":"prod""#),
                State::ProdLocked => line.contains(r#"in":""#),
                State::DevWithKey => false,
            };
            if derives && peak > BUDGET {
                assert!(peak <= ARGON + BESIDE_ARGON, "{what}: peak {peak}");
            } else {
                assert!(peak <= BUDGET, "{what}: peak {peak}");
                worst_peak = worst_peak.max(peak);
            }
            assert!(reply.len() <= MAX_RESPONSE_LEN, "{what}: {}", reply.len());
            // Nothing hostile is answered at length: errors repeat very little.
            if reply.windows(7).any(|w| w == br#""error""#) {
                assert!(reply.len() <= 2048, "{what}: {} byte error", reply.len());
                longest_error = longest_error.max(reply.len());
            }
        }
    }
    println!(
        "{} lines; worst peak {worst_peak} bytes, longest error {longest_error} bytes",
        lines.len()
    );
}

/// An RSA-8192 public key, the largest subject key that is certified.
fn rsa_8192() -> String {
    let mut blob = Vec::new();
    put_string(&mut blob, b"ssh-rsa");
    put_string(&mut blob, &[1, 0, 1]);
    let mut modulus = vec![0xA5u8; 1025];
    modulus[0] = 0;
    put_string(&mut blob, &modulus);
    format!("ssh-rsa {}", b64_encode(&blob))
}

// The reply cap must never cut a certificate the device agreed to sign. This
// packs a request line with what expands most: the largest key and key ID, the
// most map entries with the shortest names (each costs more in the certificate
// than in JSON), and principals up to the line limit.
#[test]
fn the_largest_certificate_fits_the_reply_cap_with_room_to_spare() {
    let map = |tag: char| -> String {
        let entries: Vec<String> = (0..MAX_MAP_ENTRIES)
            .map(|i| format!("\"{tag}{i:x}\":\"v\""))
            .collect();
        entries.join(",")
    };
    let mut line = format!(
        r#"{{"signSshKey":{{"ssh_key":"{}","key_id":"{}","validity":"24h","permissions":{{{}}},"custom_attributes":{{{}}},"critical_options":{{{}}},"principals":["#,
        rsa_8192(),
        "k".repeat(MAX_KEY_ID_LEN),
        map('p'),
        map('c'),
        map('o'),
    );
    let tail = "]}}";
    let principal = format!("\"{}\"", "p".repeat(MAX_PRINCIPAL_LEN));
    loop {
        let room = MAX_LINE - line.len() - tail.len();
        if room > principal.len() {
            line.push_str(&principal);
        } else if room > 3 {
            line.push_str(&format!("\"{}\"", "p".repeat(room - 3)));
        } else {
            break;
        }
        line.push(',');
    }
    line.pop();
    line.push_str(tail);
    assert!(line.len() > MAX_LINE - 8 && line.len() <= MAX_LINE);

    let image = image(State::DevWithKey);
    let mut flash = MockFlash::new();
    let mut h = boot(&mut flash, &image);
    let (reply, peak) = measure(&mut h, line.as_bytes());

    let text = String::from_utf8_lossy(&reply);
    assert!(
        text.starts_with(r#"{"signSshKey":{"signed_key":"ssh-rsa-cert"#),
        "{}",
        &text[..text.len().min(200)]
    );
    println!(
        "largest certificate reply {} bytes, peak {peak}",
        reply.len()
    );
    // Keep a clear margin between the largest legitimate reply and the cap.
    assert!(reply.len() > 20 * 1024, "{}", reply.len());
    assert!(
        reply.len() <= MAX_RESPONSE_LEN - 7 * 1024,
        "{}",
        reply.len()
    );
    assert!(peak <= BUDGET, "peak {peak}");
}

/// A PIN check that cannot get its working memory is answered with an error
/// and costs no attempt: a short heap is not the caller's guess, and the right
/// PIN must still work once there is room. Without the check before the
/// counter is touched, each of these would use up an attempt (and, before the
/// allocation could fail, reset the device).
#[test]
fn a_pin_check_without_its_memory_costs_no_attempt() {
    let image = image(State::ProdLocked);
    let mut flash = MockFlash::new();
    let mut h = boot(&mut flash, &image);
    let unlock = br#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#;
    let text = |reply: Vec<u8>| String::from_utf8(reply).unwrap();

    for _ in 0..3 {
        REFUSE_FROM.set(ARGON);
        let reply = h.process_line(unlock);
        REFUSE_FROM.set(0);
        let reply = text(reply);
        assert!(reply.contains("ERR_INTERNAL"), "{reply}");
    }
    let reply = text(h.process_line(br#"{"hsm":{"status":{}}}"#));
    assert!(reply.contains(r#""retryRemaining":10"#), "{reply}");

    let reply = text(h.process_line(unlock));
    assert!(!reply.contains("\"error\""), "{reply}");
}
