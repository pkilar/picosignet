//! Authentication of the flash records, and the migration of version 2 ones.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde_json::Value;

use super::Hsm;
use crate::hal::{FlashStore, Region, PAGE_LEN, SECTOR_LEN};
use crate::keys::{authorized_line, CaKey};
use crate::state::DeviceState;
use crate::storage::{
    self, mock_key, plant_v2_record, AbPair, Argon2Params, DeviceConfig, KeyAlg, Mode, RecordKey,
    Stored, WrapType,
};
use crate::testhal::{MockClock, MockEntropy, MockFlash, MOCK_DEVICE_SECRET};
use crate::wrap::{dev_kek, pin_kek, wrap_secret, wrap_secret_v2};

type Dev<'a> = Hsm<MockEntropy, MockClock, &'a mut MockFlash>;

const PIN: &str = "correct-pin";
const NEW_PIN: &str = "another-pin";
#[cfg(feature = "legacy-v2-records")]
const BAD: &str = "wrong-pin!";
const T0: i64 = 1_700_000_000;
const ARGON: Argon2Params = Argon2Params {
    m_cost: 32,
    t_cost: 1,
    parallelism: 1,
};
/// The regions that hold records.
const RECORDS: [Region; 6] = [
    Region::TimeA,
    Region::TimeB,
    Region::ConfigA,
    Region::ConfigB,
    Region::KeyA,
    Region::KeyB,
];

const STATUS: &str = r#"{"hsm":{"status":{}}}"#;
const GET_KEY: &str = r#"{"hsm":{"getPublicKey":{}}}"#;

fn boot(f: &mut MockFlash) -> Dev<'_> {
    Hsm::boot(MockEntropy::new(0xA11CE), MockClock::new(), f)
}

fn call<F: FlashStore>(h: &mut Hsm<MockEntropy, MockClock, F>, json: &str) -> Value {
    serde_json::from_slice(&h.process_line(json.as_bytes())).expect("response is valid JSON")
}

fn pin_line(command: &str, pin: &str) -> String {
    match command {
        "unlock" => format!(r#"{{"hsm":{{"unlock":{{"pin":"{pin}"}}}}}}"#),
        "changePin" => {
            format!(r#"{{"hsm":{{"changePin":{{"currentPin":"{pin}","newPin":"{NEW_PIN}"}}}}}}"#)
        }
        "factoryReset" => {
            format!(r#"{{"hsm":{{"factoryReset":{{"confirm":"ERASE","pin":"{pin}"}}}}}}"#)
        }
        "rebootBootloader" => format!(r#"{{"hsm":{{"rebootBootloader":{{"pin":"{pin}"}}}}}}"#),
        _ => unreachable!("{command}"),
    }
}

fn set_time(t: i64) -> String {
    format!(r#"{{"hsm":{{"setTime":{{"unixSeconds":{t}}}}}}}"#)
}

fn ok(r: &Value) -> bool {
    r["error"].is_null() && r["hsm"]["error"].is_null()
}

fn code(r: &Value) -> &str {
    r["hsm"]["error"]["code"].as_str().unwrap_or("")
}

fn status<F: FlashStore>(h: &mut Hsm<MockEntropy, MockClock, F>) -> Value {
    call(h, STATUS)["hsm"]["status"].take()
}

fn public_key<F: FlashStore>(h: &mut Hsm<MockEntropy, MockClock, F>) -> Option<String> {
    call(h, GET_KEY)["hsm"]["getPublicKey"]["publicKey"]
        .as_str()
        .map(ToString::to_string)
}

fn ca(byte: u8) -> (Vec<u8>, Vec<u8>, String) {
    let secret = vec![byte; 48];
    let public = CaKey::from_secret(&secret).unwrap().public_bytes();
    (
        secret,
        public.to_vec(),
        authorized_line(&public, "picosignet-ca"),
    )
}

/// The public key line of the genuine CA of every image built here.
fn genuine() -> String {
    ca(0x11).2
}

fn config(mode: Mode) -> DeviceConfig {
    DeviceConfig {
        mode,
        argon2: ARGON,
        max_retries: if mode == Mode::Prod { 5 } else { 0 },
        wipe_on_lockout: false,
        fw_version: [0, 3, 0],
    }
}

fn key_blob(mode: Mode, secret_byte: u8, v2: bool) -> Vec<u8> {
    let (secret, public, _) = ca(secret_byte);
    let salt = [7u8; 16];
    let (kek, wrap_type) = match mode {
        Mode::Dev => (dev_kek(&MOCK_DEVICE_SECRET), WrapType::DevKek),
        Mode::Prod => (
            pin_kek(PIN.as_bytes(), &salt, &ARGON, &MOCK_DEVICE_SECRET).unwrap(),
            WrapType::PinKek,
        ),
    };
    let wrap = if v2 { wrap_secret_v2 } else { wrap_secret };
    wrap(
        &kek,
        KeyAlg::P384,
        wrap_type,
        &secret,
        &public,
        &salt,
        &[9; 12],
    )
    .to_bytes()
}

fn floor_payload(floor: i64) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[..8].copy_from_slice(&floor.to_be_bytes());
    p[8..].copy_from_slice(&900u32.to_be_bytes());
    p
}

/// The flash earlier firmware left: version 2 records, the key in both copies,
/// and with `floor` a time floor of `T0` followed by `ticks` minutes of uptime.
fn v2_image(mode: Mode, key: bool, floor: Option<usize>) -> MockFlash {
    let mut f = MockFlash::new();
    plant_v2_record(&mut f, Region::ConfigA, 1, &config(mode).to_bytes());
    if key {
        let blob = key_blob(mode, 0x11, true);
        plant_v2_record(&mut f, Region::KeyA, 1, &blob);
        plant_v2_record(&mut f, Region::KeyB, 2, &blob);
    }
    if let Some(ticks) = floor {
        plant_v2_record(&mut f, Region::TimeA, 1, &floor_payload(T0));
        for i in 0..ticks {
            f.corrupt(Region::TimeA, PAGE_LEN + i, 0x00);
        }
    }
    f
}

/// A device this firmware set up: version 3 records only, locked if prod.
fn v3_image(mode: Mode) -> MockFlash {
    let mut f = v2_image(mode, true, None);
    for region in RECORDS {
        f.erase(region).unwrap();
    }
    let key = mock_key();
    let cfg = config(mode).to_bytes();
    storage::CONFIG.replace(&mut f, &key, &cfg).unwrap();
    let blob = key_blob(mode, 0x11, false);
    storage::KEY.replace(&mut f, &key, &blob).unwrap();
    storage::TIME_FLOOR
        .replace(&mut f, &key, &floor_payload(T0))
        .unwrap();
    f
}

fn sector(f: &mut MockFlash, region: Region) -> Vec<u8> {
    let mut buf = vec![0u8; SECTOR_LEN];
    f.read(region, &mut buf).unwrap();
    buf
}

fn put_sector(f: &mut MockFlash, region: Region, image: &[u8]) {
    f.erase(region).unwrap();
    f.program(region, 0, image).unwrap();
}

#[cfg(feature = "legacy-v2-records")]
fn copy_of(f: &MockFlash) -> MockFlash {
    let mut c = MockFlash::new();
    assert!(c.restore(&f.snapshot()));
    c
}

#[cfg(feature = "legacy-v2-records")]
/// The record version a sector's header names.
fn version(f: &MockFlash, region: Region) -> Option<u16> {
    (0..4)
        .map(|i| f.peek(region, i))
        .eq(*b"UHSM")
        .then(|| u16::from_be_bytes([f.peek(region, 4), f.peek(region, 5)]))
}

#[cfg(feature = "legacy-v2-records")]
/// No sector still holds a version 2 record, and the key is in both copies.
fn assert_migrated(f: &mut MockFlash, key: bool) {
    for region in RECORDS {
        assert_ne!(version(f, region), Some(2), "{region:?}");
    }
    let mac = mock_key();
    assert_eq!(storage::CONFIG.is_mirrored(f, &mac), Ok(true));
    assert_eq!(storage::KEY.is_mirrored(f, &mac), Ok(true));
    let cfg = storage::CONFIG.read_latest(f, &mac).unwrap();
    assert!(matches!(cfg, Some(Stored::Authentic(_))));
    let blob = storage::KEY.read_latest(f, &mac).unwrap();
    assert_eq!(matches!(blob, Some(Stored::Authentic(_))), key);
}

fn attempts(f: &mut MockFlash) -> usize {
    crate::pin::count(f).unwrap()
}

/// Four ways to make a record of `region`'s pair without the record key, each
/// as a whole sector with sequence number `seq`.
fn forgeries(pair: AbPair, seq: u32, payload: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut f = MockFlash::new();
    plant_v2_record(&mut f, pair.a, seq, payload);
    let v2 = sector(&mut f, pair.a);
    let mut crc = v2.clone();
    crc[5] = 3;
    let sum = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&crc[..12 + payload.len()]);
    crc[12 + payload.len()..16 + payload.len()].copy_from_slice(&sum.to_be_bytes());
    out.push(("version 3 with a CRC", crc));
    let mut zero = v2;
    zero[5] = 3;
    zero[12 + payload.len()..44 + payload.len()].fill(0);
    out.push(("version 3 with a zero tag", zero));
    let other = RecordKey::derive(&[0xEE; 32]);
    let mut f = MockFlash::new();
    storage::plant_record_with(&mut f, &other, pair.a, seq, payload);
    out.push(("another device's tag", sector(&mut f, pair.a)));
    let elsewhere = if pair.a == storage::KEY.a {
        storage::CONFIG
    } else {
        storage::KEY
    };
    let mut f = MockFlash::new();
    storage::plant_record_with(&mut f, &mock_key(), elsewhere.a, seq, payload);
    out.push(("moved from another pair", sector(&mut f, elsewhere.a)));
    out
}

/// The forged payloads of the config, key and time-floor attacks.
fn forged_payloads() -> [(AbPair, Vec<u8>); 3] {
    let mut dev = config(Mode::Dev);
    dev.max_retries = 255;
    [
        (storage::CONFIG, dev.to_bytes()),
        (storage::KEY, key_blob(Mode::Prod, 0x66, false)),
        (storage::TIME_FLOOR, floor_payload(T0 + 10_000_000).to_vec()),
    ]
}

/// What must hold for a migrated production device whatever was forged: the
/// attacker's key is never reported and the real retry budget and floor apply.
fn assert_forgery_had_no_effect(h: &mut Dev<'_>, ctx: &str) {
    assert_eq!(h.state(), DeviceState::ProdLocked, "{ctx}");
    let s = status(h);
    assert_eq!(s["mode"], "prod", "{ctx}");
    assert_eq!(s["retryRemaining"], 5, "{ctx}");
    assert!(s.get("legacyRecords").is_none(), "{ctx}");
    assert_eq!(public_key(h), Some(genuine()), "{ctx}");
    let r = call(h, &set_time(T0 + 10_000_000));
    assert_eq!(code(&r), "ERR_BAD_REQUEST", "{ctx}: {r}");
    assert!(ok(&call(h, &set_time(T0 + 60))), "{ctx}");
    assert!(ok(&call(h, &pin_line("unlock", PIN))), "{ctx}");
}

// Fails on CRC-only records and without the tag check: the forged record with
// the higher number is the one read. The numbers cover a tie with the genuine
// record, the next number, and one far ahead.
#[test]
fn a_forged_record_beside_a_genuine_one_takes_no_effect() {
    for (pair, payload) in forged_payloads() {
        for seq in [1, 2, 1000, 0x7fff_0000] {
            for (what, image) in forgeries(pair, seq, &payload) {
                for region in [pair.a, pair.b] {
                    let mut f = v3_image(Mode::Prod);
                    put_sector(&mut f, region, &image);
                    let ctx = format!("{what}, number {seq}, in {region:?}");
                    assert_forgery_had_no_effect(&mut boot(&mut f), &ctx);
                }
            }
        }
    }
}

// A pair holding only forged data is a fault, not an empty pair.
#[test]
fn a_pair_of_forged_records_is_a_fault() {
    for (pair, payload) in forged_payloads() {
        for (what, image) in forgeries(pair, 1, &payload) {
            let mut f = v3_image(Mode::Prod);
            put_sector(&mut f, pair.a, &image);
            put_sector(&mut f, pair.b, &image);
            let ctx = format!("{what} in {:?}", pair.a);
            let before = f.snapshot();
            let mut h = boot(&mut f);
            if pair.a == storage::TIME_FLOOR.a {
                let r = call(&mut h, &set_time(T0));
                assert_eq!(code(&r), "ERR_FLASH", "{ctx}: {r}");
                assert_eq!(public_key(&mut h), Some(genuine()), "{ctx}");
            } else {
                assert_eq!(h.state(), DeviceState::StorageFault, "{ctx}");
                assert_eq!(public_key(&mut h), None, "{ctx}");
                let r = call(&mut h, &pin_line("unlock", PIN));
                assert_eq!(code(&r), "ERR_FLASH", "{ctx}: {r}");
                let r = call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
                assert_eq!(code(&r), "ERR_FLASH", "{ctx}: {r}");
                drop(h);
                assert!(f.snapshot() == before, "{ctx}");
            }
        }
    }
}

#[test]
fn a_changed_bit_anywhere_in_a_record_makes_it_invalid() {
    let key = mock_key();
    for pair in [storage::CONFIG, storage::KEY, storage::TIME_FLOOR] {
        let mut f = MockFlash::new();
        pair.write(&mut f, &key, b"a payload of some bytes")
            .unwrap();
        let image = sector(&mut f, pair.a);
        // Header, payload and tag.
        for at in 0..storage::record_len(23) {
            for bit in [0x01u8, 0x80] {
                let mut bad = image.clone();
                bad[at] ^= bit;
                put_sector(&mut f, pair.a, &bad);
                assert_eq!(pair.read_latest(&mut f, &key), Ok(None), "byte {at}");
                assert!(pair.read_latest_fail_closed(&mut f, &key).is_err());
                assert_eq!(pair.copies_intact(&mut f, &key), Ok(false));
            }
        }
    }
}

// The tag covers the pair, not the copy: either copy may hold a record.
#[test]
fn a_record_is_accepted_in_either_copy_of_its_own_pair_only() {
    let key = mock_key();
    let pairs = [storage::CONFIG, storage::KEY, storage::TIME_FLOOR];
    for from in pairs {
        let mut f = MockFlash::new();
        from.write(&mut f, &key, b"payload").unwrap();
        let image = sector(&mut f, from.a);
        for to in pairs {
            let mut f = MockFlash::new();
            put_sector(&mut f, to.b, &image);
            let read = to.read_latest(&mut f, &key).unwrap();
            assert_eq!(read.is_some(), to.a == from.a, "{:?} -> {:?}", from.a, to.a);
        }
    }
}

#[test]
fn lengths_an_attacker_chooses_are_bounded_by_the_sector() {
    let key = mock_key();
    let pair = storage::CONFIG;
    // An empty payload is a record like any other.
    let mut f = MockFlash::new();
    pair.write(&mut f, &key, b"").unwrap();
    assert_eq!(
        pair.read_latest(&mut f, &key),
        Ok(Some(Stored::Authentic(Vec::new())))
    );
    // The longest that fits, then a tag cut off by the end of the sector.
    let max = SECTOR_LEN - storage::record_len(0);
    pair.write(&mut f, &key, &vec![0; max]).unwrap();
    assert!(pair.write(&mut f, &key, &vec![0; max + 1]).is_err());
    let image = sector(&mut f, pair.b);
    for len in [
        max + 1,
        max + 31,
        max + 32,
        SECTOR_LEN - 12,
        SECTOR_LEN,
        0xFFFF,
    ] {
        for version in [2u8, 3] {
            let mut bad = image.clone();
            bad[5] = version;
            bad[10..12].copy_from_slice(&(len as u16).to_be_bytes());
            let mut f = MockFlash::new();
            put_sector(&mut f, pair.a, &bad);
            assert_eq!(pair.read_latest(&mut f, &key), Ok(None), "{len}");
        }
    }
}

#[test]
fn the_record_key_is_neither_kek() {
    let mac = crate::wrap::record_mac_key(&MOCK_DEVICE_SECRET);
    assert_ne!(*mac, *dev_kek(&MOCK_DEVICE_SECRET));
    assert_ne!(*mac, MOCK_DEVICE_SECRET);
}

#[test]
fn prepare_for_bootloader_wipes_the_record_key() {
    let mut f = v3_image(Mode::Dev);
    let mut h = boot(&mut f);
    assert!(h.record_key.is_some());
    assert!(ok(&call(&mut h, r#"{"hsm":{"rebootBootloader":{}}}"#)));
    assert!(h.record_key.is_none());
    // A reboot that is called off finds the records as before.
    h.relock_on_transport_reset();
    assert_eq!(h.state(), DeviceState::DevReady);
    assert_eq!(public_key(&mut h), Some(genuine()));
    assert!(status(&mut h).get("legacyRecords").is_none());
}

// ---- the device secret -----------------------------------------------------

#[test]
fn without_the_device_secret_any_stored_data_is_a_fault() {
    let image = v3_image(Mode::Prod);
    for only in RECORDS.iter().map(Some).chain([None]) {
        let mut f = MockFlash::without_device_secret();
        assert!(f.restore(&image.snapshot()));
        if let Some(only) = only {
            for region in RECORDS {
                if region != *only {
                    f.erase(region).unwrap();
                }
            }
        }
        let before = f.snapshot();
        let mut h = boot(&mut f);
        let ctx = format!("{only:?}");
        assert_eq!(h.state(), DeviceState::StorageFault, "{ctx}");
        for command in ["unlock", "changePin", "factoryReset", "rebootBootloader"] {
            let r = call(&mut h, &pin_line(command, PIN));
            assert_eq!(code(&r), "ERR_FLASH", "{ctx} {command}: {r}");
            let message = r["hsm"]["error"]["message"].as_str().unwrap();
            assert!(message.contains("device secret is unavailable"), "{r}");
        }
        assert_eq!(public_key(&mut h), None, "{ctx}");
        assert!(!ok(&call(&mut h, &set_time(T0))), "{ctx}");
        drop(h);
        assert!(f.snapshot() == before, "{ctx}: written to");
        assert_eq!(attempts(&mut f), 0);
    }
}

#[test]
fn a_blank_device_without_a_device_secret_stays_uninitialized_and_unwritten() {
    let mut f = MockFlash::without_device_secret();
    let before = f.snapshot();
    let mut h = boot(&mut f);
    assert_eq!(h.state(), DeviceState::Uninitialized);
    assert_eq!(code(&call(&mut h, &set_time(T0))), "ERR_INTERNAL");
    for line in [
        r#"{"hsm":{"init":{"mode":"dev"}}}"#,
        r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2"}}}"#,
    ] {
        assert_eq!(code(&call(&mut h, line)), "ERR_INTERNAL");
    }
    drop(h);
    assert!(f.snapshot() == before);
}

// ---- without the legacy-v2-records feature ----------------------------------

#[cfg(not(feature = "legacy-v2-records"))]
#[test]
fn a_version_2_image_is_a_fault_without_the_feature() {
    for mode in [Mode::Dev, Mode::Prod] {
        for floor in [None, Some(3)] {
            let mut f = v2_image(mode, true, floor);
            let before = f.snapshot();
            let mut h = boot(&mut f);
            assert_eq!(h.state(), DeviceState::StorageFault);
            assert_eq!(public_key(&mut h), None);
            assert_eq!(code(&call(&mut h, &pin_line("unlock", PIN))), "ERR_FLASH");
            assert!(status(&mut h).get("legacyRecords").is_none());
            drop(h);
            assert!(f.snapshot() == before);
        }
    }
    // A version 2 floor alone leaves the clock refused.
    let mut f = v2_image(Mode::Dev, false, Some(0));
    f.erase(Region::ConfigA).unwrap();
    let mut h = boot(&mut f);
    assert_eq!(code(&call(&mut h, &set_time(T0))), "ERR_FLASH");
}

// ---- version 2 records ------------------------------------------------------

#[cfg(feature = "legacy-v2-records")]
mod legacy {
    use super::*;
    use crate::storage::KeyBlob;

    /// Every number the two copies can be given, in every mix of generations.
    #[test]
    fn a_version_3_record_beats_a_version_2_one_whatever_the_numbers() {
        let key = mock_key();
        let seqs = [0, 1, 2, 0x7FFF_FFFF, 0x8000_0000, u32::MAX - 1, u32::MAX];
        for a in seqs {
            for b in seqs {
                for v3_in_a in [true, false] {
                    let mut f = MockFlash::new();
                    let (v3, v2, sv3, sv2) = if v3_in_a {
                        (Region::KeyA, Region::KeyB, a, b)
                    } else {
                        (Region::KeyB, Region::KeyA, b, a)
                    };
                    storage::plant_record(&mut f, v3, sv3, b"new");
                    plant_v2_record(&mut f, v2, sv2, b"old");
                    let want = Ok(Some(Stored::Authentic(b"new".to_vec())));
                    let ctx = format!("{a:#x} {b:#x} {v3_in_a}");
                    assert_eq!(storage::KEY.read_latest(&mut f, &key), want, "{ctx}");
                    assert_eq!(
                        storage::KEY.read_latest_fail_closed(&mut f, &key),
                        want,
                        "{ctx}"
                    );
                    // The next write goes over the version 2 record.
                    let mut w = copy_of(&f);
                    let target = storage::KEY.write_located(&mut w, &key, b"next").unwrap();
                    assert_eq!(target, v2, "{ctx}");
                    assert_eq!(
                        storage::KEY.read_latest(&mut w, &key),
                        Ok(Some(Stored::Authentic(b"next".to_vec()))),
                        "{ctx}"
                    );
                    // The repair overwrites it with the record in use.
                    storage::KEY.heal(&mut f, &key).unwrap();
                    assert_eq!(version(&f, v2), Some(3), "{ctx}");
                    assert_eq!(storage::KEY.read_latest(&mut f, &key), want, "{ctx}");
                }
            }
        }
    }

    #[test]
    fn a_version_2_record_is_never_copied_by_the_repair() {
        let key = mock_key();
        for state in 0..3 {
            let mut f = MockFlash::new();
            plant_v2_record(&mut f, Region::KeyA, 4, b"old");
            match state {
                1 => plant_v2_record(&mut f, Region::KeyB, 3, b"older"),
                2 => f.corrupt(Region::KeyB, 0, 0x00),
                _ => {}
            }
            let before = f.snapshot();
            storage::KEY.heal(&mut f, &key).unwrap();
            assert!(f.snapshot() == before, "{state}");
            assert_eq!(
                storage::KEY.read_latest(&mut f, &key),
                Ok(Some(Stored::Legacy(b"old".to_vec())))
            );
        }
    }

    // ---- what a locked legacy device says ----

    // Fails when the public key of an unauthenticated record is reported.
    #[test]
    fn a_locked_legacy_device_reports_nothing_from_its_key_record() {
        let mut f = v2_image(Mode::Prod, true, None);
        let before = f.snapshot();
        let mut h = boot(&mut f);
        assert_eq!(h.state(), DeviceState::ProdLocked);
        let s = status(&mut h);
        assert_eq!(s["legacyRecords"], true);
        assert_eq!(s["keyPresent"], true);
        assert!(s.get("keyType").is_none(), "{s}");
        let r = call(&mut h, GET_KEY);
        assert_eq!(code(&r), "ERR_LOCKED", "{r}");
        assert!(r["hsm"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unlock once"));
        let r = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
        assert_eq!(r["hsm"]["selfTest"]["ok"], true, "{r}");
        // A wrong PIN is counted and migrates nothing.
        let r = call(&mut h, &pin_line("unlock", BAD));
        assert_eq!(code(&r), "ERR_BAD_PIN", "{r}");
        assert_eq!(public_key(&mut h), None);
        assert_eq!(status(&mut h)["legacyRecords"], true);
        drop(h);
        for (i, region) in RECORDS.iter().enumerate() {
            let at = i * SECTOR_LEN;
            assert!(sector(&mut f, *region) == before[at..at + SECTOR_LEN]);
        }
    }

    // ---- migration ----

    /// What every migrated production device does, with `pin` in force.
    fn assert_works(f: &mut MockFlash, pin: &str) {
        let mut h = boot(f);
        assert_eq!(h.state(), DeviceState::ProdLocked);
        assert!(status(&mut h).get("legacyRecords").is_none());
        assert_eq!(public_key(&mut h), Some(genuine()));
        let r = call(&mut h, &pin_line("unlock", pin));
        assert!(ok(&r), "{r}");
        assert_eq!(public_key(&mut h), Some(genuine()));
    }

    #[test]
    fn the_first_unlock_migrates_a_production_device() {
        for floor in [None, Some(0), Some(7)] {
            let mut f = v2_image(Mode::Prod, true, floor);
            let mut h = boot(&mut f);
            assert_eq!(status(&mut h)["legacyRecords"], true);
            let r = call(&mut h, &pin_line("unlock", PIN));
            assert!(ok(&r), "{r}");
            let s = status(&mut h);
            assert!(s.get("legacyRecords").is_none(), "{s}");
            assert_eq!(s["state"], "prodReady");
            assert_eq!(s["keyType"], "ecdsa-sha2-nistp384");
            assert_eq!(public_key(&mut h), Some(genuine()));
            drop(h);
            assert_migrated(&mut f, true);
            let tf = crate::timefloor::TimeFloor::load(&mut f, &MockClock::new(), &mock_key());
            let now = tf.unwrap().map(|tf| tf.now(&MockClock::new()));
            assert_eq!(now, floor.map(|ticks| T0 + 60 * ticks as i64));
            assert_works(&mut f, PIN);
        }
    }

    #[test]
    fn every_command_that_unwraps_migrates() {
        for command in ["unlock", "changePin", "rebootBootloader"] {
            let mut f = v2_image(Mode::Prod, true, Some(2));
            let r = call(&mut boot(&mut f), &pin_line(command, PIN));
            assert!(ok(&r), "{command}: {r}");
            assert_migrated(&mut f, true);
            let pin = if command == "changePin" { NEW_PIN } else { PIN };
            assert_works(&mut f, pin);
        }
    }

    #[test]
    fn the_key_of_a_legacy_device_is_replaced_after_an_unlock() {
        let mut f = v2_image(Mode::Prod, true, Some(2));
        let mut h = boot(&mut f);
        assert!(ok(&call(&mut h, &pin_line("unlock", PIN))));
        let line = format!(r#"{{"hsm":{{"generateKey":{{"force":true,"pin":"{PIN}"}}}}}}"#);
        let r = call(&mut h, &line);
        let new = r["hsm"]["generateKey"]["publicKey"].as_str().unwrap();
        assert_ne!(new, genuine());
        drop(h);
        assert_migrated(&mut f, true);
        assert_eq!(public_key(&mut boot(&mut f)).as_deref(), Some(new));
    }

    #[test]
    fn a_dev_device_is_migrated_at_boot() {
        for floor in [None, Some(7)] {
            let mut f = v2_image(Mode::Dev, true, floor);
            let mut h = boot(&mut f);
            assert_eq!(h.state(), DeviceState::DevReady);
            let s = status(&mut h);
            assert!(s.get("legacyRecords").is_none(), "{s}");
            assert_eq!(s["unlocked"], true);
            assert_eq!(public_key(&mut h), Some(genuine()));
            drop(h);
            assert_migrated(&mut f, true);
        }
        // With no key there is only the config and the floor to rewrite.
        for floor in [None, Some(7)] {
            let mut f = v2_image(Mode::Dev, false, floor);
            let s = status(&mut boot(&mut f));
            assert!(s.get("legacyRecords").is_none(), "{s}");
            assert_migrated(&mut f, false);
        }
    }

    #[test]
    fn an_ed25519_record_migrates_and_still_only_rotates() {
        let mut f = v2_image(Mode::Prod, false, None);
        let salt = [7u8; 16];
        let kek = pin_kek(PIN.as_bytes(), &salt, &ARGON, &MOCK_DEVICE_SECRET).unwrap();
        let blob = wrap_secret_v2(
            &kek,
            KeyAlg::Ed25519,
            WrapType::PinKek,
            &[5; 32],
            &[6; 32],
            &salt,
            &[9; 12],
        );
        plant_v2_record(&mut f, Region::KeyA, 1, &blob.to_bytes());
        let mut h = boot(&mut f);
        assert_eq!(code(&call(&mut h, GET_KEY)), "ERR_LOCKED");
        assert!(ok(&call(&mut h, &pin_line("unlock", PIN))));
        assert_eq!(code(&call(&mut h, GET_KEY)), "ERR_LEGACY_KEY");
        assert_eq!(status(&mut h)["keyType"], "ssh-ed25519");
        drop(h);
        assert_migrated(&mut f, true);
    }

    /// The pairs that must never be seen: a version 3 key record next to a
    /// config or floor still read from version 2.
    fn assert_key_is_migrated_last(f: &mut MockFlash, ctx: &str) {
        let mac = mock_key();
        let v3 = |f: &mut MockFlash, pair: AbPair| {
            !matches!(pair.read_latest(f, &mac), Ok(Some(Stored::Legacy(_))))
        };
        if matches!(
            storage::KEY.read_latest(f, &mac),
            Ok(Some(Stored::Authentic(_)))
        ) {
            assert!(v3(f, storage::CONFIG), "{ctx}: config");
            assert!(v3(f, storage::TIME_FLOOR), "{ctx}: floor");
        }
    }

    // The power goes, or one operation fails, at every erase and program of the
    // request that migrates.
    #[test]
    fn a_migration_cut_at_any_write_keeps_the_key_and_finishes_later() {
        for floor in [None, Some(4)] {
            for command in ["unlock", "changePin"] {
                let start = v2_image(Mode::Prod, true, floor);
                let mut whole = copy_of(&start);
                let line = pin_line(command, PIN);
                let base = whole.write_ops();
                assert!(ok(&call(&mut boot(&mut whole), &line)));
                let writes = whole.write_ops() - base;
                assert!(writes >= 8, "{writes}");
                for cut in 0..writes {
                    for lasting in [true, false] {
                        let ctx = format!("{command} {floor:?} cut {cut} {lasting}");
                        let mut f = copy_of(&start);
                        let mut h = boot(&mut f);
                        h.flash.fail_write_after(cut, lasting);
                        let r = call(&mut h, &line);
                        drop(h);
                        f.clear_op_faults();
                        assert_key_is_migrated_last(&mut f, &ctx);
                        // The request that migrates still succeeds when the
                        // one failed write was the migration's (after the
                        // attempt counter's two).
                        if command == "unlock" && !lasting && cut >= 2 {
                            assert!(ok(&r), "{ctx}: {r}");
                        }
                        // Which PIN is in force now.
                        let changed = command == "changePin"
                            && boot(&mut copy_of(&f))
                                .process_line(pin_line("unlock", NEW_PIN).as_bytes())
                                .starts_with(br#"{"hsm":{"unlock""#);
                        let pin = if changed { NEW_PIN } else { PIN };
                        if command == "changePin" && ok(&r) {
                            assert!(changed, "{ctx}: {r}");
                        }
                        let mut h = boot(&mut f);
                        assert_eq!(h.state(), DeviceState::ProdLocked, "{ctx}");
                        let reported = public_key(&mut h);
                        assert!(reported.is_none() || reported == Some(genuine()), "{ctx}");
                        // Past a backoff and a counter the cut left ticked.
                        h.mono.advance_secs(60);
                        let r = call(&mut h, &pin_line("unlock", pin));
                        assert!(ok(&r), "{ctx}: {r}");
                        assert!(status(&mut h).get("legacyRecords").is_none(), "{ctx}");
                        assert_eq!(public_key(&mut h), Some(genuine()), "{ctx}");
                        drop(h);
                        for region in RECORDS {
                            assert_ne!(version(&f, region), Some(2), "{ctx} {region:?}");
                        }
                        if floor.is_some() {
                            assert!(floor_of(&mut f) >= T0 + 240, "{ctx}");
                        }
                        assert_works(&mut f, pin);
                    }
                }
            }
        }
    }

    #[test]
    fn a_dev_migration_cut_at_any_write_keeps_the_key_and_finishes_later() {
        for floor in [None, Some(4)] {
            let start = v2_image(Mode::Dev, true, floor);
            let mut whole = copy_of(&start);
            let base = whole.write_ops();
            drop(boot(&mut whole));
            let writes = whole.write_ops() - base;
            for cut in 0..writes {
                for lasting in [true, false] {
                    let ctx = format!("{floor:?} cut {cut} {lasting}");
                    let mut f = copy_of(&start);
                    f.fail_write_after(cut, lasting);
                    let mut h = boot(&mut f);
                    // The boot that could not finish still serves the key.
                    assert_eq!(h.state(), DeviceState::DevReady, "{ctx}");
                    assert_eq!(public_key(&mut h), Some(genuine()), "{ctx}");
                    drop(h);
                    f.clear_op_faults();
                    assert_key_is_migrated_last(&mut f, &ctx);
                    let mut h = boot(&mut f);
                    assert_eq!(public_key(&mut h), Some(genuine()), "{ctx}");
                    assert!(status(&mut h).get("legacyRecords").is_none(), "{ctx}");
                    drop(h);
                    assert_migrated(&mut f, true);
                }
            }
        }
    }

    // Without a key the floor must be rewritten before the config, or it would
    // be refused from then on.
    #[test]
    fn a_keyless_dev_migration_cut_at_any_write_loses_neither_record() {
        let start = v2_image(Mode::Dev, false, Some(4));
        let mut whole = copy_of(&start);
        let base = whole.write_ops();
        drop(boot(&mut whole));
        for cut in 0..whole.write_ops() - base {
            for lasting in [true, false] {
                let ctx = format!("cut {cut} {lasting}");
                let mut f = copy_of(&start);
                f.fail_write_after(cut, lasting);
                drop(boot(&mut f));
                f.clear_op_faults();
                let mut h = boot(&mut f);
                assert_eq!(h.state(), DeviceState::DevReady, "{ctx}");
                assert!(status(&mut h).get("legacyRecords").is_none(), "{ctx}");
                assert!(ok(&call(&mut h, &set_time(T0 + 300))), "{ctx}");
                drop(h);
                assert_migrated(&mut f, false);
            }
        }
    }

    #[test]
    fn a_failed_migration_refuses_what_would_strand_the_key() {
        // The config cannot be rewritten: the PIN change is refused whole.
        let mut f = v2_image(Mode::Prod, true, None);
        f.set_silent_program_drop(Some(Region::ConfigB));
        let mut h = boot(&mut f);
        let r = call(&mut h, &pin_line("changePin", PIN));
        assert_eq!(code(&r), "ERR_FLASH", "{r}");
        assert!(ok(&call(&mut h, &pin_line("unlock", PIN))));
        assert_eq!(status(&mut h)["legacyRecords"], true);
        // Authenticated by the unwrap, so reported although still version 2.
        assert_eq!(public_key(&mut h), Some(genuine()));
        let line = format!(r#"{{"hsm":{{"generateKey":{{"force":true,"pin":"{PIN}"}}}}}}"#);
        assert_eq!(code(&call(&mut h, &line)), "ERR_FLASH");
        h.flash.set_silent_program_drop(None);
        assert!(ok(&call(&mut h, &pin_line("unlock", PIN))));
        assert!(status(&mut h).get("legacyRecords").is_none());
    }

    #[test]
    fn a_dev_key_that_does_not_unwrap_is_never_reported_or_migrated() {
        let mut f = v2_image(Mode::Dev, false, None);
        let other = key_blob(Mode::Prod, 0x66, true);
        plant_v2_record(&mut f, Region::KeyA, 1, &other);
        let before = f.snapshot();
        let mut h = boot(&mut f);
        assert_eq!(h.state(), DeviceState::DevReady);
        assert_eq!(code(&call(&mut h, GET_KEY)), "ERR_LOCKED");
        let r = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        assert_eq!(code(&r), "ERR_LOCKED", "{r}");
        assert_eq!(status(&mut h)["legacyRecords"], true);
        drop(h);
        assert!(f.snapshot() == before);
    }

    #[test]
    fn an_unreadable_pin_counter_migrates_nothing() {
        let mut f = v2_image(Mode::Prod, true, Some(1));
        let before = f.snapshot();
        let mut h = boot(&mut f);
        h.flash.set_read_fault(Some(Region::PinCounter));
        for command in ["unlock", "changePin", "factoryReset", "rebootBootloader"] {
            let r = call(&mut h, &pin_line(command, PIN));
            assert_eq!(code(&r), "ERR_FLASH", "{command}: {r}");
        }
        drop(h);
        f.set_read_fault(None);
        assert!(f.snapshot() == before);
    }

    #[test]
    fn a_legacy_device_can_be_reset_and_wiped_on_lockout() {
        for recovery in [false, true] {
            let mut f = v2_image(Mode::Prod, true, Some(1));
            let mut h = boot(&mut f);
            h.set_physical_recovery_authorized(recovery);
            let r = call(&mut h, &pin_line("factoryReset", PIN));
            assert!(ok(&r), "{r}");
            assert_eq!(h.state(), DeviceState::Uninitialized);
            drop(h);
            assert!(RECORDS.iter().all(|&r| version(&f, r).is_none()));
        }

        let mut f = v2_image(Mode::Prod, true, None);
        let mut wipe = config(Mode::Prod);
        wipe.max_retries = 1;
        wipe.wipe_on_lockout = true;
        plant_v2_record(&mut f, Region::ConfigA, 1, &wipe.to_bytes());
        let mut h = boot(&mut f);
        let r = call(&mut h, &pin_line("unlock", BAD));
        assert_eq!(code(&r), "ERR_LOCKED_OUT", "{r}");
        assert_eq!(status(&mut h)["keyPresent"], false);
        drop(h);
        assert!(version(&f, Region::KeyA).is_none() && version(&f, Region::KeyB).is_none());
        assert_eq!(version(&f, Region::ConfigA), Some(2), "nothing rewritten");
        assert_eq!(boot(&mut f).state(), DeviceState::LockedOut);
    }

    // ---- the time floor of a legacy device ----

    fn floor_of(f: &mut MockFlash) -> i64 {
        let m = MockClock::new();
        let tf = crate::timefloor::TimeFloor::load(f, &m, &mock_key());
        tf.unwrap().unwrap().now(&m)
    }

    // Fails if a floor read from a version 2 record is written as version 3
    // before the migration.
    #[test]
    fn a_legacy_floor_is_absorbed_in_ram_and_stored_by_the_migration() {
        let mut f = v2_image(Mode::Prod, true, Some(2));
        let record = sector(&mut f, Region::TimeA);
        let mut h = boot(&mut f);
        assert!(ok(&call(&mut h, &set_time(T0 + 120 + 500))));
        assert_eq!(sector(h.flash, Region::TimeA), record, "no new record");
        assert_eq!(version(h.flash, Region::TimeB), None);
        // Uptime still goes into the tick log of the old record.
        h.mono.advance_secs(120);
        call(&mut h, STATUS);
        assert_eq!(version(h.flash, Region::TimeB), None);
        assert_eq!(h.flash.peek(Region::TimeA, PAGE_LEN + 3), 0x00);
        assert!(ok(&call(&mut h, &pin_line("unlock", PIN))));
        drop(h);
        assert_eq!(floor_of(&mut f), T0 + 120 + 500 + 120);
        assert_migrated(&mut f, true);
    }

    #[test]
    fn a_full_tick_log_is_not_rolled_over_into_a_version_3_record() {
        let mut f = v2_image(Mode::Prod, true, Some(SECTOR_LEN - PAGE_LEN - 1));
        let mut h = boot(&mut f);
        for _ in 0..3 {
            h.mono.advance_secs(600);
            call(&mut h, STATUS);
        }
        assert_eq!(version(h.flash, Region::TimeB), None);
        assert_eq!(version(h.flash, Region::TimeA), Some(2));
        assert!(ok(&call(&mut h, &pin_line("unlock", PIN))));
        drop(h);
        let ticks = (SECTOR_LEN - PAGE_LEN - 1) as i64;
        assert_eq!(floor_of(&mut f), T0 + 60 * ticks + 1800);
    }

    #[test]
    fn a_recovery_re_anchor_replaces_a_legacy_floor_with_the_hosts_time() {
        let mut f = v2_image(Mode::Prod, true, Some(0));
        let mut h = boot(&mut f);
        h.set_physical_recovery_authorized(true);
        assert!(ok(&call(&mut h, &set_time(T0 + 5_000_000))));
        drop(h);
        assert_eq!(floor_of(&mut f), T0 + 5_000_000);
        assert_eq!(version(&f, Region::TimeB), Some(3));
    }

    // A blank device can hold a floor from earlier firmware; it must survive
    // `init`, or the floor would be refused next to the new key.
    #[test]
    fn init_migrates_the_floor_left_on_a_blank_device() {
        for init in [
            r#"{"hsm":{"init":{"mode":"dev"}}}"#,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2"}}}"#,
        ] {
            let mut f = v2_image(Mode::Dev, false, Some(5));
            f.erase(Region::ConfigA).unwrap();
            let mut h = boot(&mut f);
            assert_eq!(status(&mut h)["legacyRecords"], true);
            let r = call(&mut h, init);
            assert!(ok(&r), "{r}");
            assert!(status(&mut h).get("legacyRecords").is_none());
            drop(h);
            let mut h = boot(&mut f);
            assert!(ok(&call(&mut h, &set_time(T0 + 300))), "{init}");
        }
    }

    // ---- attacks on a migrated device ----

    fn erase_pair(f: &mut MockFlash, pair: AbPair) {
        f.erase(pair.a).unwrap();
        f.erase(pair.b).unwrap();
    }

    // Fails on CRC-only records: the planted record with the higher number wins.
    #[test]
    fn a_version_2_record_planted_beside_a_version_3_one_loses() {
        for (pair, payload) in [
            (storage::CONFIG, forged_payloads()[0].1.clone()),
            (storage::KEY, key_blob(Mode::Prod, 0x66, true)),
            (storage::TIME_FLOOR, forged_payloads()[2].1.clone()),
        ] {
            for region in [pair.a, pair.b] {
                for seq in [0, 3, 0x7FFF_FFFF, u32::MAX] {
                    let mut f = v3_image(Mode::Prod);
                    plant_v2_record(&mut f, region, seq, &payload);
                    let ctx = format!("{region:?} {seq:#x}");
                    let mut h = boot(&mut f);
                    assert_forgery_had_no_effect(&mut h, &ctx);
                    drop(h);
                    // The key pair is repaired at boot.
                    if pair.a == storage::KEY.a {
                        assert_eq!(version(&f, region), Some(3), "{ctx}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_version_2_config_cannot_replace_an_erased_one() {
        for mode in [Mode::Dev, Mode::Prod] {
            let mut f = v3_image(Mode::Prod);
            erase_pair(&mut f, storage::CONFIG);
            let mut forged = config(mode);
            forged.max_retries = 255;
            plant_v2_record(&mut f, Region::ConfigA, 9, &forged.to_bytes());
            let before = f.snapshot();
            let mut h = boot(&mut f);
            assert_eq!(h.state(), DeviceState::StorageFault);
            assert_eq!(code(&call(&mut h, &pin_line("unlock", PIN))), "ERR_FLASH");
            let r = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
            assert_eq!(code(&r), "ERR_FLASH", "{r}");
            assert!(status(&mut h).get("legacyRecords").is_none());
            drop(h);
            assert!(f.snapshot() == before);
        }
    }

    #[test]
    fn a_version_2_floor_cannot_replace_an_erased_one_without_a_key() {
        let mut f = v3_image(Mode::Dev);
        erase_pair(&mut f, storage::KEY);
        erase_pair(&mut f, storage::TIME_FLOOR);
        plant_v2_record(&mut f, Region::TimeA, 9, &floor_payload(0));
        assert_eq!(code(&call(&mut boot(&mut f), &set_time(T0))), "ERR_FLASH");
    }

    #[test]
    fn a_version_2_floor_cannot_replace_an_erased_one() {
        for floor in [0, T0 + 10_000_000] {
            let mut f = v3_image(Mode::Prod);
            erase_pair(&mut f, storage::TIME_FLOOR);
            plant_v2_record(&mut f, Region::TimeB, 9, &floor_payload(floor));
            let mut h = boot(&mut f);
            assert_eq!(code(&call(&mut h, &set_time(T0))), "ERR_FLASH");
            // Nor does an unlock take it over.
            assert!(ok(&call(&mut h, &pin_line("unlock", PIN))));
            assert_eq!(code(&call(&mut h, &set_time(T0))), "ERR_FLASH");
            drop(h);
            assert_eq!(version(&f, Region::TimeB), Some(2));
        }
    }

    // The floor is migrated before the config, so a version 2 floor next to a
    // version 3 config was planted, whatever the key pair holds: nothing, a
    // key record put back from before the migration, or junk with a good CRC.
    #[test]
    fn a_version_2_floor_beside_a_version_3_config_is_refused_whatever_the_key_is() {
        let planted = T0 + 10_000_000;
        let old_key = key_blob(Mode::Prod, 0x11, true);
        let mut junk = vec![0x5A; old_key.len()];
        junk[0] = old_key[0];
        for (what, key) in [
            ("no key", None),
            ("an old key record", Some(old_key)),
            ("junk", Some(junk)),
        ] {
            let mut f = v3_image(Mode::Prod);
            erase_pair(&mut f, storage::KEY);
            erase_pair(&mut f, storage::TIME_FLOOR);
            if let Some(blob) = &key {
                plant_v2_record(&mut f, Region::KeyA, 1, blob);
            }
            plant_v2_record(&mut f, Region::TimeA, 1, &floor_payload(planted));
            let mut h = boot(&mut f);
            for t in [planted + 60, T0] {
                let r = call(&mut h, &set_time(t));
                assert_eq!(code(&r), "ERR_FLASH", "{what}: {r}");
            }
            // Nor does a PIN command take the floor over, whatever it answers.
            call(&mut h, &pin_line("unlock", PIN));
            let r = call(&mut h, &set_time(planted + 60));
            assert_eq!(code(&r), "ERR_FLASH", "{what}: {r}");
            assert_eq!(status(&mut h)["clockSet"], false, "{what}");
            drop(h);
            assert_eq!(version(&f, Region::TimeA), Some(2), "{what}");
            assert_eq!(version(&f, Region::TimeB), None, "{what}");
        }
    }

    // A config no firmware writes is not used. The memory cost would not fit
    // the heap, the time cost would never finish, and a production device
    // with no attempt allowed is locked out (and may wipe) on the first
    // unlock: each would cost the owner an attempt or the key.
    #[test]
    fn a_version_2_config_no_firmware_writes_is_a_fault_and_costs_no_attempt() {
        let spoil: [fn(&mut DeviceConfig); 8] = [
            |c| c.argon2.m_cost = u32::MAX,
            |c| c.argon2.m_cost = Argon2Params::MAX_M_COST + 1,
            |c| c.argon2.m_cost = 0,
            |c| c.argon2.t_cost = 0,
            |c| c.argon2.t_cost = u32::MAX,
            |c| c.argon2.parallelism = 0,
            |c| c.argon2.parallelism = 2,
            |c| c.max_retries = 0,
        ];
        for (case, spoil) in spoil.iter().enumerate() {
            let mut f = v2_image(Mode::Prod, true, None);
            let mut forged = config(Mode::Prod);
            forged.wipe_on_lockout = true;
            spoil(&mut forged);
            plant_v2_record(&mut f, Region::ConfigA, 9, &forged.to_bytes());
            let before = f.snapshot();
            let mut h = boot(&mut f);
            assert_eq!(h.state(), DeviceState::StorageFault, "case {case}");
            let r = call(&mut h, &pin_line("unlock", PIN));
            assert_eq!(code(&r), "ERR_FLASH", "case {case}: {r}");
            drop(h);
            assert_eq!(attempts(&mut f), 0, "case {case}");
            assert!(f.snapshot() == before, "case {case}");
        }
    }

    // The attacker's key in a version 2 record, every version 3 copy of the key
    // erased: nothing is reported, and the real PIN costs attempts.
    #[test]
    fn a_planted_version_2_key_is_neither_reported_nor_unlocked() {
        for erase_config_and_floor in [false, true] {
            let mut f = v3_image(Mode::Prod);
            erase_pair(&mut f, storage::KEY);
            if erase_config_and_floor {
                erase_pair(&mut f, storage::CONFIG);
                erase_pair(&mut f, storage::TIME_FLOOR);
                plant_v2_record(&mut f, Region::ConfigA, 1, &config(Mode::Prod).to_bytes());
            }
            plant_v2_record(&mut f, Region::KeyA, 7, &key_blob(Mode::Prod, 0x66, false));
            let mut h = boot(&mut f);
            assert_eq!(h.state(), DeviceState::ProdLocked);
            assert_eq!(code(&call(&mut h, GET_KEY)), "ERR_LOCKED");
            for used in 1..=5 {
                h.mono.advance_secs(60);
                let r = call(&mut h, &pin_line("unlock", PIN));
                let want = if used < 5 {
                    "ERR_BAD_PIN"
                } else {
                    "ERR_LOCKED_OUT"
                };
                assert_eq!(code(&r), want, "{r}");
                assert_eq!(public_key(&mut h), None);
            }
        }
    }

    // Fails if the AEAD does not bind the record generation: the genuine blob of
    // a version 3 record would open from a version 2 one.
    #[test]
    fn a_version_3_key_payload_reframed_as_version_2_does_not_unwrap() {
        for mode in [Mode::Prod, Mode::Dev] {
            let mut f = v3_image(mode);
            let blob = storage::KEY.read_latest(&mut f, &mock_key()).unwrap();
            let blob = blob.unwrap().into_content();
            assert!(KeyBlob::from_bytes(&blob).is_some());
            erase_pair(&mut f, storage::KEY);
            plant_v2_record(&mut f, Region::KeyA, 1, &blob);
            let mut h = boot(&mut f);
            assert_eq!(public_key(&mut h), None, "{mode:?}");
            assert_eq!(status(&mut h)["unlocked"], false);
            if mode == Mode::Prod {
                let r = call(&mut h, &pin_line("unlock", PIN));
                assert_eq!(code(&r), "ERR_BAD_PIN", "{r}");
                drop(h);
                assert_eq!(attempts(&mut f), 1);
            }
        }
    }
}

// Whole flash images made of genuine, damaged and planted sectors.
mod image_fuzz {
    use super::*;
    use crate::storage::plant_record;

    /// xorshift64*, so that every run builds the same images.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: usize) -> usize {
            ((self.next() >> 32) % n as u64) as usize
        }

        fn pick<T: Copy>(&mut self, of: &[T]) -> T {
            of[self.below(of.len())]
        }

        fn byte(&mut self) -> u8 {
            (self.next() >> 56) as u8
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| self.byte()).collect()
        }
    }

    /// The six record sectors, both copies of each pair next to each other.
    const SECTORS: [Region; 6] = [
        Region::ConfigA,
        Region::ConfigB,
        Region::KeyA,
        Region::KeyB,
        Region::TimeA,
        Region::TimeB,
    ];
    const CONFIG: usize = 0;
    const KEY: usize = 1;
    const TIME: usize = 2;

    /// The CA bytes of the genuine prod and dev devices.
    const DEVICES: [(Mode, u8); 2] = [(Mode::Prod, 0x11), (Mode::Dev, 0x22)];

    /// The genuine sectors, indexed by version (2, 3), device and pair.
    type Pool = [[[Vec<u8>; 3]; 2]; 2];

    fn pool() -> Pool {
        [true, false].map(|v2| {
            DEVICES.map(|(mode, byte)| {
                [
                    (Region::ConfigA, config(mode).to_bytes()),
                    (Region::KeyA, key_blob(mode, byte, v2)),
                    (Region::TimeA, floor_payload(T0).to_vec()),
                ]
                .map(|(region, payload)| {
                    let mut f = MockFlash::new();
                    if v2 {
                        plant_v2_record(&mut f, region, 1, &payload);
                    } else {
                        plant_record(&mut f, region, 1, &payload);
                    }
                    sector(&mut f, region)
                })
            })
        })
    }

    fn sequence(r: &mut Rng) -> u32 {
        let any = r.next() as u32;
        r.pick(&[
            0,
            1,
            2,
            3,
            0x7FFF_FFFF,
            0x8000_0000,
            u32::MAX - 1,
            u32::MAX,
            any,
        ])
    }

    fn unix_time(r: &mut Rng) -> i64 {
        let any = r.next() as i64;
        let far = T0 + 1_000_000_000;
        r.pick(&[i64::MIN, -1, 0, 1, T0, far, i64::MAX - 1, i64::MAX, any])
    }

    fn hostile_config(r: &mut Rng) -> Vec<u8> {
        let mut c = config(r.pick(&[Mode::Dev, Mode::Prod]));
        c.max_retries = r.pick(&[0, 1, 2, 5, 255]);
        c.wipe_on_lockout = r.below(2) == 0;
        // Mostly cheap work factors, so that unlock runs. The others include
        // refused ones and, rarely, the most expensive legal ones.
        c.argon2 = if r.below(5) < 3 {
            Argon2Params {
                m_cost: r.pick(&[8, 32]),
                t_cost: r.pick(&[1, 2]),
                parallelism: 1,
            }
        } else {
            Argon2Params {
                m_cost: r.pick(&[0, 7, 8, 32, 256, 257, u32::MAX]),
                t_cost: r.pick(&[0, 1, 2, 64, 65, u32::MAX]),
                parallelism: r.pick(&[0, 1, 2, 255]),
            }
        };
        let mut b = c.to_bytes();
        match r.below(8) {
            0 => b.truncate(r.below(b.len())),
            1 => b[0] = r.byte(),
            2 => b.resize(b.len() + r.below(200), 0xFF),
            _ => {}
        }
        b
    }

    fn hostile_key(r: &mut Rng) -> Vec<u8> {
        let tag = r.pick(&[0u8, 3, 4, 5, 6, 7]);
        let exact = match tag {
            3 | 4 => 1 + 12 + 32 + 32 + 32,
            _ => 1 + 12 + 97 + 48 + 32,
        };
        let len = r.pick(&[0, 1, exact - 1, exact, exact, exact, exact + 1]);
        let mut b = r.bytes(len);
        if let Some(first) = b.first_mut() {
            *first = tag;
        }
        b
    }

    fn hostile_floor(r: &mut Rng) -> Vec<u8> {
        let mut b = vec![0u8; r.pick(&[0, 1, 7, 8, 9, 11, 12, 12, 12, 13, 300, 4040])];
        let t = unix_time(r).to_be_bytes();
        for (i, byte) in b.iter_mut().take(12).enumerate() {
            *byte = match t.get(i) {
                Some(&v) => v,
                None => {
                    let any = r.byte();
                    r.pick(&[0, 1, 0xFF, any])
                }
            };
        }
        b
    }

    /// A version 2 record, which anyone can write, with a hostile payload. Now
    /// and then the payload is that of another pair.
    fn hostile_v2(r: &mut Rng, pair: usize) -> Vec<u8> {
        let which = if r.below(5) == 0 { r.below(3) } else { pair };
        let payload = match which {
            CONFIG => hostile_config(r),
            KEY => hostile_key(r),
            _ => hostile_floor(r),
        };
        let region = SECTORS[2 * pair];
        let mut f = MockFlash::new();
        plant_v2_record(&mut f, region, sequence(r), &payload);
        sector(&mut f, region)
    }

    /// A header with odd fields over an erased or random sector.
    fn odd_header(r: &mut Rng) -> Vec<u8> {
        let mut s = if r.below(2) == 0 {
            r.bytes(SECTOR_LEN)
        } else {
            vec![0xFF; SECTOR_LEN]
        };
        let version: u16 = r.pick(&[0, 1, 2, 3, 4, 0xFFFF]);
        let any = r.next() as u16;
        let len: u16 = r.pick(&[
            0, 1, 8, 12, 15, 190, 4048, 4051, 4052, 4064, 4080, 4083, 4084, 4085, 4092, 4095, 4096,
            0xFFFF, any,
        ]);
        s[..4].copy_from_slice(b"UHSM");
        s[4..6].copy_from_slice(&version.to_be_bytes());
        s[6..10].copy_from_slice(&sequence(r).to_be_bytes());
        s[10..12].copy_from_slice(&len.to_be_bytes());
        s
    }

    fn any_sector(r: &mut Rng, p: &Pool, pair: usize, mixed: bool) -> (Vec<u8>, &'static str) {
        let (version, device) = (r.below(2), r.below(2));
        match r.below(if mixed { 13 } else { 8 }) {
            0 => (vec![0xFF; SECTOR_LEN], "erased"),
            1 => (r.bytes(SECTOR_LEN), "random"),
            2 => (odd_header(r), "header"),
            3..=5 => (hostile_v2(r, pair), "v2-hostile"),
            6 => {
                let mut s = p[version][device][pair].clone();
                s[r.below(260)..].fill(0xFF);
                if r.below(3) == 0 {
                    s[r.below(240)] ^= 1 << r.below(8);
                }
                (s, "truncated")
            }
            7 => (vec![0; SECTOR_LEN], "zero"),
            8..=9 => (p[0][device][pair].clone(), "v2-genuine"),
            _ => (p[1][device][pair].clone(), "v3-genuine"),
        }
    }

    fn image(r: &mut Rng, p: &Pool, mixed: bool) -> (MockFlash, [&'static str; 6]) {
        let mut f = MockFlash::new();
        let mut kinds = [""; 6];
        // Half of the mixed images start from one genuine device, so that the
        // commands reach the unlocked states.
        let coherent = mixed && r.below(2) == 0;
        let (version, device) = (r.below(2), r.below(2));
        for (i, region) in SECTORS.into_iter().enumerate() {
            let pair = i / 2;
            let (mut s, kind) = if coherent && r.below(5) != 0 {
                let kind = ["v2-genuine", "v3-genuine"][version];
                (p[version][device][pair].clone(), kind)
            } else {
                any_sector(r, p, pair, mixed)
            };
            // The tick log of the time floor.
            if pair == TIME && r.below(6) == 0 {
                for byte in &mut s[PAGE_LEN..][..r.pick(&[1, 2, 255, 256, 3839, 3840])] {
                    let any = r.byte();
                    *byte = r.pick(&[0, 0x7F, any]);
                }
            }
            kinds[i] = kind;
            put_sector(&mut f, region, &s);
        }
        match r.below(8) {
            0 => {
                for i in 0..r.below(10) {
                    f.corrupt(Region::PinCounter, i, 0);
                }
            }
            1 => put_sector(&mut f, Region::PinCounter, &vec![0; SECTOR_LEN]),
            2 => put_sector(&mut f, Region::PinCounter, &r.bytes(SECTOR_LEN)),
            _ => {}
        }
        (f, kinds)
    }

    fn authentic(f: &mut MockFlash, pair: AbPair) -> bool {
        matches!(
            pair.read_latest(f, &mock_key()),
            Ok(Some(Stored::Authentic(_)))
        )
    }

    /// About eight commands, whatever state the device is in.
    fn drive(h: &mut Dev<'_>, r: &mut Rng) {
        let lines = [
            STATUS.to_string(),
            GET_KEY.to_string(),
            r#"{"hsm":{"selfTest":{}}}"#.to_string(),
            pin_line("unlock", PIN),
            pin_line("unlock", PIN),
            pin_line("unlock", "wrong-pin!"),
            set_time(T0),
            set_time(T0 + 500),
            set_time(T0 + 2_000_000_000),
            r#"{"hsm":{"generateKey":{"force":true}}}"#.to_string(),
            format!(r#"{{"hsm":{{"generateKey":{{"force":true,"pin":"{PIN}"}}}}}}"#),
            pin_line("changePin", PIN),
            r#"{"hsm":{"init":{"mode":"dev"}}}"#.to_string(),
            r#"{"hsm":{"lock":{}}}"#.to_string(),
            r#"{"getEnclaveMetrics":{}}"#.to_string(),
            r#"{"loadKeySigner":{}}"#.to_string(),
        ];
        for _ in 0..8 {
            if r.below(3) == 0 {
                h.mono.advance_secs(r.pick(&[1, 60, 3600, 400_000]));
            }
            if r.below(25) == 0 {
                h.relock_on_transport_reset();
            }
            call(h, &lines[r.below(lines.len())]);
        }
        if r.below(20) == 0 {
            let reset = [
                r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#.to_string(),
                pin_line("factoryReset", PIN),
            ];
            call(h, &reset[r.below(2)]);
        }
    }

    fn fuzz(seed: u64, images: usize, mixed: bool) {
        let p = pool();
        let mut r = Rng(seed);
        let keys = DEVICES.map(|(_, byte)| ca(byte).2);
        for it in 0..images {
            let (mut f, kinds) = image(&mut r, &p, mixed);
            let at = format!("seed {seed:#x}, image {it}, sectors {kinds:?}");

            let key_v3 = authentic(&mut f, storage::KEY);
            let config_v3 = authentic(&mut f, storage::CONFIG);
            let used = attempts(&mut f);

            let mut h = boot(&mut f);
            let state = h.state();
            let first = public_key(&mut h);
            status(&mut h);
            assert!(
                attempts(h.flash) <= used,
                "a boot spent a PIN attempt: {at}"
            );
            if let Some(key) = &first {
                assert!(keys.contains(key), "foreign key reported: {at}");
                if matches!(state, DeviceState::ProdLocked | DeviceState::LockedOut) {
                    assert!(key_v3, "locked key without a version 3 record: {at}");
                }
            }
            if h.time_floor.is_some_and(|tf| tf.is_legacy()) {
                assert!(
                    !key_v3 && !config_v3,
                    "version 2 time floor beside version 3 records: {at}"
                );
            }
            #[cfg(not(feature = "legacy-v2-records"))]
            {
                assert!(first.is_none() || key_v3, "version 2 key served: {at}");
                // `h` still borrows the flash.
                let time_v3 = authentic(h.flash, storage::TIME_FLOOR);
                assert!(
                    key_v3
                        || config_v3
                        || time_v3
                        || matches!(
                            state,
                            DeviceState::Uninitialized | DeviceState::StorageFault
                        ),
                    "state {state:?} read from version 2 records: {at}"
                );
            }

            if r.below(10) == 0 {
                h.set_physical_recovery_authorized(true);
            }
            drive(&mut h, &mut r);
            drop(h);
            public_key(&mut boot(&mut f));
        }
    }

    #[test]
    fn planted_and_damaged_images_never_serve_a_foreign_key() {
        fuzz(0x5EED_0001, 1200, false);
    }

    #[test]
    fn mixed_genuine_and_planted_images_keep_the_record_rules() {
        fuzz(0x5EED_0002, 1200, true);
    }
}
