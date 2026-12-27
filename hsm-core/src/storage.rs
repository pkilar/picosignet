//! Power-fail-safe, authenticated flash storage.
//!
//! Structured records — [`DeviceConfig`], [`KeyBlob`], and the dispatcher's
//! trusted-time-floor payload — each live in an A/B sector pair. A record is
//! `magic | version | seq | len | payload | tag`, where the tag is an
//! HMAC-SHA-256 under the device's [`RecordKey`] over the pair's identity and
//! every byte before it. Writes target the copy that does not hold the latest
//! record, with the next `seq`, so that record survives an interruption
//! mid-write. Reads pick the newest copy whose tag verifies ([`newer`] orders
//! `seq` across wrap-around).
//!
//! Earlier firmware wrote version 2 records, which end in a CRC-32 instead.
//! With the `legacy-v2-records` feature one is read only when its pair holds
//! no authentic record, and it comes back as [`Stored::Legacy`]: anyone who
//! can write the flash can have made it.
//!
//! A new key record revokes its predecessor, so it is stored in both copies
//! ([`AbPair::replace`]) and a pair left unequal is repaired ([`AbPair::heal`]).
//!
//! The PIN attempt counter ([`crate::pin`]) uses the `PinCounter` sector
//! directly with a bit-clear tick scheme and is handled there.

use alloc::vec;
use alloc::vec::Vec;
#[cfg(any(test, feature = "legacy-v2-records"))]
use crc::{Crc, CRC_32_ISO_HDLC};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::hal::{FlashStore, HalError, Region, PAGE_LEN, SECTOR_LEN};
use crate::wrap::record_mac_key;

/// Record magic: ASCII "UHSM".
const MAGIC: [u8; 4] = *b"UHSM";
/// Record schema version. v3 replaced the CRC with an HMAC tag. v1 records are
/// rejected by the version check.
const VERSION: u16 = 3;
/// The CRC-trailed version of earlier firmware.
#[cfg(any(test, feature = "legacy-v2-records"))]
const LEGACY_VERSION: u16 = 2;
/// Header bytes preceding the payload: magic(4) + version(2) + seq(4) + len(2).
const HEADER: usize = 12;
/// Bytes of the HMAC-SHA-256 tag that ends a record.
const TAG_LEN: usize = 32;
/// First input of every record tag.
const MAC_DOMAIN: &[u8] = b"picosignet-record-v3";

#[cfg(any(test, feature = "legacy-v2-records"))]
const CRC32: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);

/// Bytes a record with `payload_len` bytes of payload occupies in its sector.
pub const fn record_len(payload_len: usize) -> usize {
    HEADER + payload_len + TAG_LEN
}

/// The key that authenticates records. It is derived from the per-device
/// secret, held only in RAM, never written or reported, and wiped on drop.
pub struct RecordKey(Zeroizing<[u8; 32]>);

impl RecordKey {
    pub fn derive(device_secret: &[u8; 32]) -> Self {
        RecordKey(record_mac_key(device_secret))
    }
}

/// Something read from a record, marked with how far it can be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored<T> {
    /// From a record whose tag verified: this device wrote it.
    Authentic(T),
    /// From a version 2 record, which anyone who can write the flash can make.
    Legacy(T),
}

impl<T> Stored<T> {
    pub fn is_legacy(&self) -> bool {
        matches!(self, Stored::Legacy(_))
    }

    /// The content, for a use that is right whether or not it is authentic.
    pub fn content(&self) -> &T {
        match self {
            Stored::Authentic(t) | Stored::Legacy(t) => t,
        }
    }

    /// [`Self::content`], by value.
    pub fn into_content(self) -> T {
        match self {
            Stored::Authentic(t) | Stored::Legacy(t) => t,
        }
    }

    /// Convert the content, keeping the mark.
    pub fn try_map<U>(self, f: impl FnOnce(T) -> Option<U>) -> Option<Stored<U>> {
        Some(match self {
            Stored::Authentic(t) => Stored::Authentic(f(t)?),
            Stored::Legacy(t) => Stored::Legacy(f(t)?),
        })
    }
}

/// A record found in one sector.
struct Found {
    seq: u32,
    payload: Stored<Vec<u8>>,
}

impl Found {
    /// Whether this record is read in preference to `other`: an authentic one
    /// beats a legacy one whatever their numbers, else the newer number wins.
    fn supersedes(&self, other: &Found) -> bool {
        match (self.payload.is_legacy(), other.payload.is_legacy()) {
            (false, true) => true,
            (true, false) => false,
            _ => newer(self.seq, other.seq),
        }
    }
}

/// Whether sequence number `a` is newer than `b`: a signed distance, so the
/// order survives `u32` wrap-around. The writers here keep the two copies a few
/// numbers apart. Numbers 2^31 or more apart have no meaningful order, but only
/// someone who writes the flash directly can arrange that, by putting back old
/// records of this device, and that already lets them choose which record is
/// read (by erasing the other copy).
fn newer(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Why [`AbPair::replace`] could not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceError {
    /// The new record was not confirmed stored. Flash may hold it or the
    /// previous one.
    NotStored,
    /// The new record is current, but the other copy may still hold an older
    /// one.
    OldCopyRemains,
}

/// An A/B sector pair providing atomic, power-fail-safe single-record storage.
#[derive(Clone, Copy)]
pub struct AbPair {
    pub a: Region,
    pub b: Region,
}

impl AbPair {
    pub const fn new(a: Region, b: Region) -> Self {
        AbPair { a, b }
    }

    /// Read the record in use across both copies. Returns its payload, or
    /// `None` if neither copy holds a valid record.
    pub fn read_latest<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
    ) -> Result<Option<Stored<Vec<u8>>>, HalError> {
        Ok(self.latest(f, key)?.map(|(_, found)| found.payload))
    }

    /// The record in use and the copy holding it; copy A if neither record
    /// supersedes the other.
    fn latest<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
    ) -> Result<Option<(Region, Found)>, HalError> {
        let ra = read_record(f, key, self.a)?;
        let rb = read_record(f, key, self.b)?;
        Ok(match (ra, rb) {
            (Some(a), Some(b)) if b.supersedes(&a) => Some((self.b, b)),
            (Some(a), _) => Some((self.a, a)),
            (None, Some(b)) => Some((self.b, b)),
            (None, None) => None,
        })
    }

    /// The other copy of the pair.
    fn peer(&self, region: Region) -> Region {
        if region == self.a {
            self.b
        } else {
            self.a
        }
    }

    /// Read the latest valid record while distinguishing a genuinely erased
    /// pair from corrupt/non-record data. A valid copy still wins over an
    /// invalid peer (the expected torn-write recovery case), but if neither
    /// copy is valid, only two fully erased sectors count as `None`.
    pub fn read_latest_fail_closed<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
    ) -> Result<Option<Stored<Vec<u8>>>, HalError> {
        Ok(self
            .read_latest_fail_closed_located(f, key)?
            .map(|(_, payload)| payload))
    }

    /// [`Self::read_latest_fail_closed`], also naming the copy the record came
    /// from, for callers that keep more state in the rest of that sector.
    #[allow(clippy::type_complexity)] // a copy and its marked payload
    pub fn read_latest_fail_closed_located<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
    ) -> Result<Option<(Region, Stored<Vec<u8>>)>, HalError> {
        let ra = read_record_state(f, key, self.a)?;
        let rb = read_record_state(f, key, self.b)?;
        match (ra, rb) {
            (RecordState::Valid(a), RecordState::Valid(b)) => {
                if b.supersedes(&a) {
                    Ok(Some((self.b, b.payload)))
                } else {
                    Ok(Some((self.a, a.payload)))
                }
            }
            (RecordState::Valid(a), _) => Ok(Some((self.a, a.payload))),
            (_, RecordState::Valid(b)) => Ok(Some((self.b, b.payload))),
            (RecordState::Erased, RecordState::Erased) => Ok(None),
            _ => Err(HalError::Flash),
        }
    }

    /// Whether both copies read back fully erased, which a damaged record does
    /// not. Needs no key.
    pub fn both_erased<F: FlashStore>(&self, f: &mut F) -> Result<bool, HalError> {
        for region in [self.a, self.b] {
            if !is_erased(&read_sector(f, region)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether each copy holds either a valid record or nothing (fully
    /// erased). A torn or corrupted copy makes this false even when the other
    /// copy still serves reads: the pair has lost its redundancy.
    pub fn copies_intact<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
    ) -> Result<bool, HalError> {
        for region in [self.a, self.b] {
            if let RecordState::Invalid = read_record_state(f, key, region)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether either copy holds a legacy record, in use or not.
    pub fn holds_legacy<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
    ) -> Result<bool, HalError> {
        for region in [self.a, self.b] {
            if read_record(f, key, region)?.is_some_and(|found| found.payload.is_legacy()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Write `payload` as a new record with the next `seq`, targeting the copy
    /// that does not hold the record in use, so that one is preserved until
    /// this write completes. The other copy keeps its older record: use
    /// [`Self::replace`] where that record must not come back.
    pub fn write<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
        payload: &[u8],
    ) -> Result<(), HalError> {
        self.write_located(f, key, payload).map(|_| ())
    }

    /// [`Self::write`], returning the copy that now holds the record.
    pub fn write_located<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
        payload: &[u8],
    ) -> Result<Region, HalError> {
        let ra = read_record(f, key, self.a)?;
        let rb = read_record(f, key, self.b)?;
        // Target a missing copy, else the superseded one (A if neither is).
        // The new record then follows the one that is kept.
        let (target, kept) = match (ra, rb) {
            (None, kept) => (self.a, kept),
            (Some(a), Some(b)) if !a.supersedes(&b) => (self.a, Some(b)),
            (kept, _) => (self.b, kept),
        };
        let new_seq = kept.map_or(1, |found| found.seq.wrapping_add(1));
        write_record(f, key, target, new_seq, payload)?;
        Ok(target)
    }

    /// Store `payload` in both copies, for a record whose replacement revokes
    /// its predecessor. The copy without the record in use is written and
    /// confirmed first, so at every point of an interruption the pair reads as
    /// either the whole previous record or the whole new one; only then is the
    /// other copy overwritten.
    pub fn replace<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
        payload: &[u8],
    ) -> Result<(), ReplaceError> {
        let (first, seq) = match self.latest(f, key).map_err(|_| ReplaceError::NotStored)? {
            Some((region, found)) => (self.peer(region), found.seq.wrapping_add(1)),
            None => (self.a, 1),
        };
        write_record(f, key, first, seq, payload).map_err(|_| ReplaceError::NotStored)?;
        let want = Stored::Authentic(payload.to_vec());
        match self.latest(f, key) {
            Ok(Some((region, found))) if region == first && found.payload == want => {}
            _ => return Err(ReplaceError::NotStored),
        }

        write_record(f, key, self.peer(first), seq.wrapping_add(1), payload)
            .map_err(|_| ReplaceError::OldCopyRemains)?;
        match self.holds_in_both(f, key, &want) {
            Ok(true) => Ok(()),
            _ => Err(ReplaceError::OldCopyRemains),
        }
    }

    /// Whether both copies hold a valid record with exactly `payload`, of the
    /// same kind.
    fn holds_in_both<F: FlashStore>(
        &self,
        f: &mut F,
        key: &RecordKey,
        payload: &Stored<Vec<u8>>,
    ) -> Result<bool, HalError> {
        for region in [self.a, self.b] {
            if !read_record(f, key, region)?.is_some_and(|found| found.payload == *payload) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// If one copy holds the record in use and the other is not a valid record
    /// with the same payload (older, damaged, erased or legacy), rewrite the
    /// other one from it. The copy holding the record in use is not touched, so
    /// a failure does not change what is read. A legacy record is never copied:
    /// that would write it as authentic.
    pub fn heal<F: FlashStore>(&self, f: &mut F, key: &RecordKey) -> Result<(), HalError> {
        let Some((region, found)) = self.latest(f, key)? else {
            return Ok(());
        };
        let Stored::Authentic(payload) = &found.payload else {
            return Ok(());
        };
        let other = self.peer(region);
        if read_record(f, key, other)?.is_some_and(|o| o.payload == found.payload) {
            return Ok(());
        }
        write_record(f, key, other, found.seq.wrapping_add(1), payload)
    }

    /// Whether the pair is fully erased, or holds one payload in both copies.
    pub fn is_mirrored<F: FlashStore>(&self, f: &mut F, key: &RecordKey) -> Result<bool, HalError> {
        Ok(match self.latest(f, key)? {
            Some((_, found)) => self.holds_in_both(f, key, &found.payload)?,
            None => self.both_erased(f)?,
        })
    }

    /// Erase both copies (factory reset).
    pub fn erase_both<F: FlashStore>(&self, f: &mut F) -> Result<(), HalError> {
        f.erase(self.a)?;
        f.erase(self.b)
    }
}

enum RecordState {
    Erased,
    Valid(Found),
    Invalid,
}

fn read_sector<F: FlashStore>(f: &mut F, region: Region) -> Result<Vec<u8>, HalError> {
    let mut buf = vec![0u8; SECTOR_LEN];
    f.read(region, &mut buf)?;
    Ok(buf)
}

fn is_erased(sector: &[u8]) -> bool {
    sector.iter().all(|&byte| byte == 0xFF)
}

fn read_record_state<F: FlashStore>(
    f: &mut F,
    key: &RecordKey,
    region: Region,
) -> Result<RecordState, HalError> {
    let buf = read_sector(f, region)?;
    if is_erased(&buf) {
        Ok(RecordState::Erased)
    } else if let Some(found) = parse_record(key, region, &buf) {
        Ok(RecordState::Valid(found))
    } else {
        Ok(RecordState::Invalid)
    }
}

/// The record in `region`, if it is valid.
fn read_record<F: FlashStore>(
    f: &mut F,
    key: &RecordKey,
    region: Region,
) -> Result<Option<Found>, HalError> {
    Ok(parse_record(key, region, &read_sector(f, region)?))
}

/// The byte naming the pair `region` belongs to, covered by the tag so that a
/// record is not accepted in another pair. The two copies share it.
fn pair_id(region: Region) -> u8 {
    match region {
        Region::ConfigA | Region::ConfigB => 1,
        Region::KeyA | Region::KeyB => 2,
        Region::TimeA | Region::TimeB => 3,
        // Holds no records.
        Region::PinCounter => 0,
    }
}

/// The HMAC over a record of `region`'s pair; `record` is header and payload.
fn record_mac(key: &RecordKey, region: Region, record: &[u8]) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.0.as_slice()).expect("HMAC accepts a key of any length");
    mac.update(MAC_DOMAIN);
    mac.update(&[pair_id(region)]);
    mac.update(record);
    mac
}

/// Parse the record in `sector`: magic, version and bounds must validate, and
/// the tag (compared in constant time) or, for a legacy record, the CRC.
fn parse_record(key: &RecordKey, region: Region, sector: &[u8]) -> Option<Found> {
    let header = sector.get(..HEADER)?;
    if header[0..4] != MAGIC {
        return None;
    }
    let version = u16::from_be_bytes([header[4], header[5]]);
    let seq = u32::from_be_bytes([header[6], header[7], header[8], header[9]]);
    let len = u16::from_be_bytes([header[10], header[11]]) as usize;
    let record = sector.get(..HEADER + len)?;
    let trailer = &sector[HEADER + len..];
    let payload = match version {
        VERSION => {
            record_mac(key, region, record)
                .verify_slice(trailer.get(..TAG_LEN)?)
                .ok()?;
            Stored::Authentic(record[HEADER..].to_vec())
        }
        #[cfg(feature = "legacy-v2-records")]
        LEGACY_VERSION => {
            if trailer.get(..4)? != CRC32.checksum(record).to_be_bytes() {
                return None;
            }
            Stored::Legacy(record[HEADER..].to_vec())
        }
        _ => return None,
    };
    Some(Found { seq, payload })
}

/// A sector image holding the header and `payload`, with `trailer_len` bytes
/// after them still erased.
fn record_image(
    version: u16,
    seq: u32,
    payload: &[u8],
    trailer_len: usize,
) -> Result<Vec<u8>, HalError> {
    if HEADER + payload.len() + trailer_len > SECTOR_LEN {
        return Err(HalError::OutOfRange);
    }
    let mut sector = vec![0xFFu8; SECTOR_LEN];
    sector[0..4].copy_from_slice(&MAGIC);
    sector[4..6].copy_from_slice(&version.to_be_bytes());
    sector[6..10].copy_from_slice(&seq.to_be_bytes());
    sector[10..12].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    sector[HEADER..HEADER + payload.len()].copy_from_slice(payload);
    Ok(sector)
}

fn write_record<F: FlashStore>(
    f: &mut F,
    key: &RecordKey,
    region: Region,
    seq: u32,
    payload: &[u8],
) -> Result<(), HalError> {
    let mut sector = record_image(VERSION, seq, payload, TAG_LEN)?;
    let end = HEADER + payload.len();
    let tag = record_mac(key, region, &sector[..end])
        .finalize()
        .into_bytes();
    sector[end..end + TAG_LEN].copy_from_slice(&tag);
    program_record(f, region, &sector, end + TAG_LEN)
}

/// Erase `region`, program the first `total` bytes of `sector` and confirm.
fn program_record<F: FlashStore>(
    f: &mut F,
    region: Region,
    sector: &[u8],
    total: usize,
) -> Result<(), HalError> {
    f.erase(region)?;
    // Program only the pages spanning the record; the rest stays erased.
    let pages = total.div_ceil(PAGE_LEN);
    for p in 0..pages {
        let off = p * PAGE_LEN;
        f.program(region, off, &sector[off..off + PAGE_LEN])?;
    }

    // Read the whole sector back. The RP2350 ROM erase/program routines report
    // no status, and a write-protected or failing chip accepts commands while
    // changing nothing, so this is the only way a lost write is noticed
    // before the caller reports success. Comparing the full sector also
    // catches an erase that left stale bits behind.
    if read_sector(f, region)? != sector {
        return Err(HalError::Flash);
    }
    Ok(())
}

/// Device operating mode, persisted in [`DeviceConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Fully operational on plug-in; CA key wrapped under a device-ID key
    /// (obfuscation only).
    Dev,
    /// Requires PIN unlock; CA key wrapped under an Argon2id(PIN) key.
    Prod,
}

/// Argon2id work factors, persisted so a device's KDF cost is fixed at init and
/// future firmware can raise it on re-init.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Iteration (time) cost.
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub parallelism: u8,
}

impl Argon2Params {
    /// The largest memory cost accepted, in KiB. The firmware heap is sized
    /// for this much beside the rest of a request
    /// (`tests/heap_budget.rs`), and no firmware has written more.
    pub const MAX_M_COST: u32 = 256;
    /// The largest time cost accepted: a few seconds per PIN check at
    /// [`Self::MAX_M_COST`] on the RP2350. Firmware has written 3, 14 and 23.
    pub const MAX_T_COST: u32 = 64;

    /// Whether firmware could have written these work factors and can run
    /// them. Anything else comes from a damaged or planted config: a memory
    /// cost the heap cannot hold, or a time cost that never finishes, would
    /// turn every PIN check into a reset or a hang, each at the price of an
    /// attempt. Argon2 itself needs 8 KiB per lane and one pass.
    pub const fn usable(&self) -> bool {
        self.parallelism == 1
            && self.m_cost >= 8
            && self.m_cost <= Self::MAX_M_COST
            && self.t_cost >= 1
            && self.t_cost <= Self::MAX_T_COST
    }
}

/// Persistent device configuration (the `CONFIG_A`/`CONFIG_B` payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceConfig {
    pub mode: Mode,
    pub argon2: Argon2Params,
    pub max_retries: u8,
    pub wipe_on_lockout: bool,
    pub fw_version: [u8; 3],
}

impl DeviceConfig {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(16);
        v.push(match self.mode {
            Mode::Dev => 0,
            Mode::Prod => 1,
        });
        v.extend_from_slice(&self.argon2.m_cost.to_be_bytes());
        v.extend_from_slice(&self.argon2.t_cost.to_be_bytes());
        v.push(self.argon2.parallelism);
        v.push(self.max_retries);
        v.push(self.wipe_on_lockout as u8);
        v.extend_from_slice(&self.fw_version);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Option<DeviceConfig> {
        // 1 + 4 + 4 + 1 + 1 + 1 + 3 = 15 (the Argon2 salt now lives in KeyBlob)
        if b.len() < 15 {
            return None;
        }
        let mode = match b[0] {
            0 => Mode::Dev,
            1 => Mode::Prod,
            _ => return None,
        };
        let m_cost = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        let t_cost = u32::from_be_bytes([b[5], b[6], b[7], b[8]]);
        let parallelism = b[9];
        let max_retries = b[10];
        let wipe_on_lockout = b[11] != 0;
        let fw_version = [b[12], b[13], b[14]];
        let argon2 = Argon2Params {
            m_cost,
            t_cost,
            parallelism,
        };
        // No firmware writes a config it could not use: work factors outside
        // [`Argon2Params::usable`], or a production device with no attempt
        // allowed, which is locked out before the first PIN is checked.
        if !argon2.usable() || (matches!(mode, Mode::Prod) && max_retries == 0) {
            return None;
        }
        Some(DeviceConfig {
            mode,
            argon2,
            max_retries,
            wipe_on_lockout,
            fw_version,
        })
    }
}

/// How the CA secret in a [`KeyBlob`] is wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapType {
    /// OTP-secret-derived KEK (dev mode).
    DevKek,
    /// Argon2id(PIN) + OTP-secret KEK (production).
    PinKek,
}

/// Which CA key algorithm a [`KeyBlob`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    /// Ed25519, the CA key type of earlier firmware. Such a record is still
    /// read, so an upgraded device can verify its PIN and rotate the key, but
    /// it is no longer used to sign.
    Ed25519,
    /// ECDSA over NIST P-384 with SHA-384 (`ecdsa-sha2-nistp384`).
    P384,
}

impl KeyAlg {
    /// Length of the wrapped secret: an Ed25519 seed or a P-384 scalar.
    pub const fn secret_len(self) -> usize {
        match self {
            KeyAlg::Ed25519 => 32,
            KeyAlg::P384 => 48,
        }
    }

    /// Length of the public key stored in the clear: a raw Ed25519 key, or an
    /// uncompressed SEC1 P-384 point (`0x04 || X || Y`).
    pub const fn public_len(self) -> usize {
        match self {
            KeyAlg::Ed25519 => 32,
            KeyAlg::P384 => 97,
        }
    }
}

/// The first byte of a key record, naming both the wrap and the key algorithm.
/// 1 and 2 were the v1 wraps without the OTP device-secret binding; they are
/// deliberately rejected so a v1 blob can never be presented to a v2 device.
/// 3 and 4 are Ed25519 under the v2 wraps (unchanged, so existing records still
/// parse and authenticate); 5 and 6 are P-384 under the same wraps.
const fn record_tag(alg: KeyAlg, wrap_type: WrapType) -> u8 {
    match (alg, wrap_type) {
        (KeyAlg::Ed25519, WrapType::DevKek) => 3,
        (KeyAlg::Ed25519, WrapType::PinKek) => 4,
        (KeyAlg::P384, WrapType::DevKek) => 5,
        (KeyAlg::P384, WrapType::PinKek) => 6,
    }
}

fn parse_record_tag(tag: u8) -> Option<(KeyAlg, WrapType)> {
    Some(match tag {
        3 => (KeyAlg::Ed25519, WrapType::DevKek),
        4 => (KeyAlg::Ed25519, WrapType::PinKek),
        5 => (KeyAlg::P384, WrapType::DevKek),
        6 => (KeyAlg::P384, WrapType::PinKek),
        _ => return None,
    })
}

/// The wrapped CA key record (`KEY_A`/`KEY_B` payload). The public key is stored
/// in the clear so `getPublicKey` works while the device is locked. The Argon2
/// `salt` is stored here (not in [`DeviceConfig`]) so the wrapped secret and the
/// salt that derives its KEK form one atomic record — a PIN rotation rewrites a
/// single KEY record and can never leave the secret wrapped under a salt that
/// the active config no longer matches. Dev-mode wraps don't use `salt`; they
/// fill it with random bytes (blobs written by older firmware hold zeros).
///
/// `pubkey` is `alg.public_len()` bytes and `ciphertext` `alg.secret_len()`
/// bytes; [`KeyBlob::from_bytes`] and [`crate::wrap::wrap_secret`] are the only
/// constructors and both enforce it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBlob {
    pub alg: KeyAlg,
    pub wrap_type: WrapType,
    pub aead_nonce: [u8; 12],
    pub pubkey: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    pub salt: [u8; 16],
}

impl KeyBlob {
    /// The record's first byte; also the first byte of the AEAD's associated
    /// data, so the tag authenticates the algorithm and wrap type.
    pub fn record_tag(&self) -> u8 {
        record_tag(self.alg, self.wrap_type)
    }

    /// Encoded length of a record holding a key of `alg`.
    const fn encoded_len(alg: KeyAlg) -> usize {
        1 + 12 + alg.public_len() + alg.secret_len() + 16 + 16
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::encoded_len(self.alg));
        v.push(self.record_tag());
        v.extend_from_slice(&self.aead_nonce);
        v.extend_from_slice(&self.pubkey);
        v.extend_from_slice(&self.ciphertext);
        v.extend_from_slice(&self.tag);
        v.extend_from_slice(&self.salt);
        v
    }

    /// Parse a record. The length must be exactly the one the first byte's
    /// algorithm implies.
    pub fn from_bytes(b: &[u8]) -> Option<KeyBlob> {
        let (&first, rest) = b.split_first()?;
        let (alg, wrap_type) = parse_record_tag(first)?;
        if b.len() != Self::encoded_len(alg) {
            return None;
        }
        let (nonce, rest) = rest.split_at(12);
        let (pubkey, rest) = rest.split_at(alg.public_len());
        let (ciphertext, rest) = rest.split_at(alg.secret_len());
        let (tag, salt) = rest.split_at(16);
        Some(KeyBlob {
            alg,
            wrap_type,
            aead_nonce: nonce.try_into().ok()?,
            pubkey: pubkey.to_vec(),
            ciphertext: ciphertext.to_vec(),
            tag: tag.try_into().ok()?,
            salt: salt.try_into().ok()?,
        })
    }
}

/// The trusted-time-floor A/B pair.
pub const TIME_FLOOR: AbPair = AbPair::new(Region::TimeA, Region::TimeB);
/// The config A/B pair.
pub const CONFIG: AbPair = AbPair::new(Region::ConfigA, Region::ConfigB);
/// The key A/B pair.
pub const KEY: AbPair = AbPair::new(Region::KeyA, Region::KeyB);

/// The record key of the mock device.
#[cfg(test)]
pub(crate) fn mock_key() -> RecordKey {
    RecordKey::derive(&crate::testhal::MOCK_DEVICE_SECRET)
}

/// The payload of a read that must not have been served from a v2 record.
#[cfg(test)]
pub(crate) fn authentic(record: Option<Stored<Vec<u8>>>) -> Option<Vec<u8>> {
    record.map(|r| match r {
        Stored::Authentic(payload) => payload,
        Stored::Legacy(_) => panic!("served from a v2 record"),
    })
}

/// [`authentic`] for a read that also names the copy.
#[cfg(test)]
pub(crate) fn authentic_at(record: Option<(Region, Stored<Vec<u8>>)>) -> Option<(Region, Vec<u8>)> {
    record.map(|(region, r)| (region, authentic(Some(r)).expect("a record")))
}

/// An authentic record of the mock device with a chosen sequence number, as
/// only putting an old one back by hand makes.
#[cfg(test)]
pub(crate) fn plant_record<F: FlashStore>(f: &mut F, region: Region, seq: u32, payload: &[u8]) {
    plant_record_with(f, &mock_key(), region, seq, payload);
}

/// [`plant_record`] under any record key: what another device would write, or
/// this device for the pair that `region` belongs to.
#[cfg(test)]
pub(crate) fn plant_record_with<F: FlashStore>(
    f: &mut F,
    key: &RecordKey,
    region: Region,
    seq: u32,
    payload: &[u8],
) {
    write_record(f, key, region, seq, payload).expect("planted");
}

/// The test-only v2 writer: a record as earlier firmware wrote it, and as anyone
/// who can write the flash can.
#[cfg(test)]
pub(crate) fn plant_v2_record<F: FlashStore>(f: &mut F, region: Region, seq: u32, payload: &[u8]) {
    let mut sector = record_image(LEGACY_VERSION, seq, payload, 4).expect("fits");
    let end = HEADER + payload.len();
    let crc = CRC32.checksum(&sector[..end]);
    sector[end..end + 4].copy_from_slice(&crc.to_be_bytes());
    program_record(f, region, &sector, end + 4).expect("planted");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hal::EntropySource;
    use crate::testhal::{MockEntropy, MockFlash};

    #[test]
    fn config_roundtrip() {
        let cfg = DeviceConfig {
            mode: Mode::Prod,
            argon2: Argon2Params {
                m_cost: 64,
                t_cost: 8,
                parallelism: 1,
            },
            max_retries: 10,
            wipe_on_lockout: true,
            fw_version: [0, 1, 0],
        };
        assert_eq!(DeviceConfig::from_bytes(&cfg.to_bytes()), Some(cfg));
    }

    // Each bound of the work factors, inclusive, and the retry limit.
    #[test]
    fn a_config_no_firmware_writes_does_not_parse() {
        let parses = |mode, m_cost, t_cost, parallelism, max_retries| {
            let cfg = DeviceConfig {
                mode,
                argon2: Argon2Params {
                    m_cost,
                    t_cost,
                    parallelism,
                },
                max_retries,
                wipe_on_lockout: true,
                fw_version: [0, 1, 0],
            };
            DeviceConfig::from_bytes(&cfg.to_bytes()).is_some()
        };
        let (max_m, max_t) = (Argon2Params::MAX_M_COST, Argon2Params::MAX_T_COST);
        // The work factors firmware has written, and the corners of the range.
        for (m, t) in [(64, 3), (256, 14), (256, 23), (8, 1), (max_m, max_t)] {
            assert!(parses(Mode::Prod, m, t, 1, 10), "{m} {t}");
            assert!(parses(Mode::Dev, m, t, 1, 0), "{m} {t}");
        }
        for (m, t, p) in [
            (7, 1, 1),
            (0, 1, 1),
            (max_m + 1, 1, 1),
            (u32::MAX, 1, 1),
            (8, 0, 1),
            (8, max_t + 1, 1),
            (8, u32::MAX, 1),
            (8, 1, 0),
            (16, 1, 2),
            (64, 3, 255),
        ] {
            assert!(!parses(Mode::Prod, m, t, p, 10), "{m} {t} {p}");
            assert!(!parses(Mode::Dev, m, t, p, 0), "{m} {t} {p}");
        }
        // A production device with no attempt allowed; one is enough.
        assert!(!parses(Mode::Prod, 256, 23, 1, 0));
        assert!(parses(Mode::Prod, 256, 23, 1, 1));
        assert!(parses(Mode::Prod, 256, 23, 1, 255));
    }

    fn blob(alg: KeyAlg, wrap_type: WrapType) -> KeyBlob {
        KeyBlob {
            alg,
            wrap_type,
            aead_nonce: [1; 12],
            pubkey: vec![2; alg.public_len()],
            ciphertext: vec![3; alg.secret_len()],
            tag: [4; 16],
            salt: [5; 16],
        }
    }

    #[test]
    fn keyblob_roundtrip() {
        for alg in [KeyAlg::Ed25519, KeyAlg::P384] {
            for wrap_type in [WrapType::DevKek, WrapType::PinKek] {
                let kb = blob(alg, wrap_type);
                assert_eq!(KeyBlob::from_bytes(&kb.to_bytes()), Some(kb));
            }
        }
    }

    #[test]
    fn keyblob_reads_the_v2_ed25519_layout_unchanged() {
        // tag 4 | nonce 12 | pubkey 32 | ciphertext 32 | tag 16 | salt 16, as
        // firmware before P-384 support wrote it.
        let mut old = vec![4u8];
        old.extend_from_slice(&[1; 12]);
        old.extend_from_slice(&[2; 32]);
        old.extend_from_slice(&[3; 32]);
        old.extend_from_slice(&[4; 16]);
        old.extend_from_slice(&[5; 16]);
        assert_eq!(old.len(), 109);
        let kb = KeyBlob::from_bytes(&old).unwrap();
        assert_eq!(kb, blob(KeyAlg::Ed25519, WrapType::PinKek));
        assert_eq!(kb.to_bytes(), old);
    }

    #[test]
    fn keyblob_rejects_v1_tags_and_wrong_lengths() {
        let p384 = blob(KeyAlg::P384, WrapType::PinKek).to_bytes();
        assert_eq!(p384.len(), 190);
        for bad_tag in [0u8, 1, 2, 7, 0xFF] {
            let mut b = p384.clone();
            b[0] = bad_tag;
            assert_eq!(KeyBlob::from_bytes(&b), None, "tag {bad_tag}");
        }
        // A P-384 tag on an Ed25519-sized record, a truncated record and one
        // with trailing bytes are all rejected.
        let mut short = blob(KeyAlg::Ed25519, WrapType::PinKek).to_bytes();
        short[0] = 6;
        assert_eq!(KeyBlob::from_bytes(&short), None);
        assert_eq!(KeyBlob::from_bytes(&p384[..189]), None);
        let mut long = p384.clone();
        long.push(0);
        assert_eq!(KeyBlob::from_bytes(&long), None);
        assert_eq!(KeyBlob::from_bytes(&[]), None);
    }

    #[test]
    fn ab_write_read_latest() {
        let mut f = MockFlash::new();
        assert_eq!(
            CONFIG
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap(),
            None
        );
        CONFIG.write(&mut f, &mock_key(), b"first").unwrap();
        assert_eq!(
            CONFIG
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap()
                .as_deref(),
            Some(&b"first"[..])
        );
        CONFIG.write(&mut f, &mock_key(), b"second").unwrap();
        assert_eq!(
            CONFIG
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap()
                .as_deref(),
            Some(&b"second"[..])
        );
        CONFIG.write(&mut f, &mock_key(), b"third").unwrap();
        assert_eq!(
            CONFIG
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap()
                .as_deref(),
            Some(&b"third"[..])
        );
    }

    #[test]
    fn write_that_does_not_stick_is_an_error() {
        let mut f = MockFlash::new();
        CONFIG.write(&mut f, &mock_key(), b"first").unwrap();
        // The next write targets copy B; make the chip ignore it.
        f.set_silent_program_drop(Some(Region::ConfigB));
        assert_eq!(
            CONFIG.write(&mut f, &mock_key(), b"second"),
            Err(HalError::Flash)
        );
        // The previous record is still the latest.
        assert_eq!(
            CONFIG
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap()
                .as_deref(),
            Some(&b"first"[..])
        );
    }

    #[test]
    fn time_floor_uses_the_same_power_fail_safe_records() {
        let mut f = MockFlash::new();
        TIME_FLOOR
            .write(&mut f, &mock_key(), &1_700_000_000i64.to_be_bytes())
            .unwrap();
        assert_eq!(
            TIME_FLOOR
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap()
                .as_deref(),
            Some(&1_700_000_000i64.to_be_bytes()[..])
        );
    }

    #[test]
    fn fail_closed_read_distinguishes_erased_from_invalid_records() {
        let mut f = MockFlash::new();
        assert_eq!(
            TIME_FLOOR
                .read_latest_fail_closed(&mut f, &mock_key())
                .map(authentic)
                .unwrap(),
            None
        );

        f.corrupt(Region::TimeA, 0, 0x00);
        assert_eq!(
            TIME_FLOOR
                .read_latest_fail_closed(&mut f, &mock_key())
                .map(authentic),
            Err(HalError::Flash)
        );
    }

    #[test]
    fn fail_closed_read_recovers_from_one_invalid_copy() {
        let mut f = MockFlash::new();
        TIME_FLOOR.write(&mut f, &mock_key(), b"old").unwrap();
        TIME_FLOOR.write(&mut f, &mock_key(), b"new").unwrap();
        f.corrupt(Region::TimeB, HEADER, 0x00);
        assert_eq!(
            TIME_FLOOR
                .read_latest_fail_closed(&mut f, &mock_key())
                .map(authentic)
                .unwrap()
                .as_deref(),
            Some(&b"old"[..])
        );
    }

    #[test]
    fn ab_survives_corrupt_newer_copy() {
        // Simulate a torn write: newest copy corrupted, older valid copy remains.
        let mut f = MockFlash::new();
        CONFIG.write(&mut f, &mock_key(), b"good-old").unwrap(); // seq1 -> A
        CONFIG.write(&mut f, &mock_key(), b"good-new").unwrap(); // seq2 -> B
                                                                 // Corrupt B (the higher-seq copy) by flipping a payload byte.
        f.corrupt(Region::ConfigB, HEADER, 0xFF);
        // read_latest must fall back to the valid older A copy.
        assert_eq!(
            CONFIG
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap()
                .as_deref(),
            Some(&b"good-old"[..])
        );
    }

    #[test]
    fn corruption_at_every_offset_never_panics() {
        // Power-fail fuzzing: corrupting any single byte must yield a clean
        // None/older-copy result, never a panic or out-of-bounds.
        for off in 0..(HEADER + 5 + 4) {
            let mut f = MockFlash::new();
            CONFIG.write(&mut f, &mock_key(), b"hello").unwrap();
            f.corrupt(Region::ConfigA, off, 0x00);
            f.corrupt(Region::ConfigA, off, 0xFF);
            let _ = CONFIG
                .read_latest(&mut f, &mock_key())
                .map(authentic)
                .unwrap();
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum CopyState {
        Erased,
        Valid(u32),
        Invalid,
    }

    fn put_copy(f: &mut MockFlash, region: Region, state: CopyState) {
        match state {
            CopyState::Erased => f.erase(region).unwrap(),
            CopyState::Valid(seq) => {
                write_record(f, &mock_key(), region, seq, &seq.to_be_bytes()).unwrap()
            }
            CopyState::Invalid => {
                write_record(f, &mock_key(), region, 9, b"torn").unwrap();
                f.corrupt(region, HEADER, 0x00);
            }
        }
    }

    // Breaks if a valid copy stops winning over an invalid one, an invalid pair
    // reads as absent in the fail-closed reader, the lower seq wins, or a read
    // error on one copy is swallowed.
    #[test]
    fn a_b_reads_follow_the_documented_rule_for_every_pair_of_copy_states() {
        use CopyState::*;
        let states = [Erased, Valid(1), Valid(2), Invalid];
        for a in states {
            for b in states {
                let mut f = MockFlash::new();
                put_copy(&mut f, Region::KeyA, a);
                put_copy(&mut f, Region::KeyB, b);
                let newest = match (a, b) {
                    (Valid(x), Valid(y)) => Some(x.max(y)),
                    (Valid(x), _) | (_, Valid(x)) => Some(x),
                    _ => None,
                };
                let want = newest.map(|s| s.to_be_bytes().to_vec());
                assert_eq!(
                    KEY.read_latest(&mut f, &mock_key()).map(authentic),
                    Ok(want.clone()),
                    "{a:?} {b:?}"
                );
                let strict = if want.is_none() && (a == Invalid || b == Invalid) {
                    Err(HalError::Flash)
                } else {
                    Ok(want)
                };
                assert_eq!(
                    KEY.read_latest_fail_closed(&mut f, &mock_key())
                        .map(authentic),
                    strict,
                    "{a:?} {b:?}"
                );
                assert_eq!(
                    KEY.copies_intact(&mut f, &mock_key()),
                    Ok(a != Invalid && b != Invalid),
                    "{a:?} {b:?}"
                );
                for region in [Region::KeyA, Region::KeyB] {
                    f.set_read_fault(Some(region));
                    assert_eq!(
                        KEY.read_latest(&mut f, &mock_key()).map(authentic),
                        Err(HalError::Flash)
                    );
                    assert_eq!(
                        KEY.read_latest_fail_closed(&mut f, &mock_key())
                            .map(authentic),
                        Err(HalError::Flash)
                    );
                }
            }
        }
    }

    // Breaks if write() targets the copy holding the newest record, which an
    // interrupted write would then destroy.
    #[test]
    fn a_write_never_touches_the_copy_holding_the_newest_record() {
        let mut f = MockFlash::new();
        let mut newest = CONFIG.write_located(&mut f, &mock_key(), b"0").unwrap();
        for i in 1..20u8 {
            let mut before = [0u8; SECTOR_LEN];
            f.read(newest, &mut before).unwrap();
            let target = CONFIG.write_located(&mut f, &mock_key(), &[i]).unwrap();
            assert_ne!(target, newest, "write {i}");
            let mut after = [0u8; SECTOR_LEN];
            f.read(newest, &mut after).unwrap();
            assert!(before == after, "write {i} changed the previous record");
            assert_eq!(
                CONFIG.read_latest(&mut f, &mock_key()).map(authentic),
                Ok(Some(vec![i]))
            );
            newest = target;
        }
    }

    // ---- sequence order ----

    #[test]
    fn newer_is_the_signed_distance() {
        for (a, b) in [
            (1, 0),
            (0, u32::MAX),
            (5, u32::MAX - 5),
            (0x8000_0000, 0x7FFF_FFFF),
        ] {
            assert!(newer(a, b), "{a:#x} {b:#x}");
            assert!(!newer(b, a), "{b:#x} {a:#x}");
        }
        for x in [0, 1, 0x8000_0000, u32::MAX] {
            assert!(!newer(x, x));
        }
    }

    #[test]
    fn a_write_after_a_maximum_sequence_record_is_not_silently_ignored() {
        let mut f = MockFlash::new();
        write_record(&mut f, &mock_key(), Region::KeyA, u32::MAX, b"old").unwrap();
        KEY.write(&mut f, &mock_key(), b"new").unwrap();
        assert_eq!(
            KEY.read_latest(&mut f, &mock_key()).map(authentic),
            Ok(Some(b"new".to_vec()))
        );
    }

    /// Plant records with the given sequence numbers (payloads "a" and "b").
    fn planted(a: Option<u32>, b: Option<u32>) -> MockFlash {
        let mut f = MockFlash::new();
        if let Some(seq) = a {
            write_record(&mut f, &mock_key(), Region::KeyA, seq, b"a").unwrap();
        }
        if let Some(seq) = b {
            write_record(&mut f, &mock_key(), Region::KeyB, seq, b"b").unwrap();
        }
        f
    }

    /// Sequence pairs around the wrap, the half range and a tie, with the
    /// payload a read must return.
    const SEQ_PAIRS: [(Option<u32>, Option<u32>, &[u8]); 10] = [
        (Some(u32::MAX), None, b"a"),
        (None, Some(u32::MAX), b"b"),
        (Some(0), None, b"a"),
        (Some(u32::MAX - 1), Some(u32::MAX), b"b"),
        (Some(0x7FFF_FFFF), Some(0x8000_0000), b"b"),
        (Some(0), Some(u32::MAX), b"a"),
        (Some(u32::MAX), Some(0), b"b"),
        (Some(5), Some(5), b"a"),
        // Exactly half the range apart: neither is newer.
        (Some(0), Some(0x8000_0000), b"a"),
        (Some(0x8000_0000), Some(0), b"a"),
    ];

    #[test]
    fn every_reader_and_writer_agrees_on_order_across_the_wrap() {
        for (a, b, want) in SEQ_PAIRS {
            let ctx = format!("{a:?} {b:?}");
            let want = want.to_vec();
            let mut f = planted(a, b);
            assert_eq!(
                KEY.read_latest(&mut f, &mock_key()).map(authentic),
                Ok(Some(want.clone())),
                "{ctx}"
            );
            assert_eq!(
                KEY.read_latest_fail_closed(&mut f, &mock_key())
                    .map(authentic),
                Ok(Some(want.clone())),
                "{ctx}"
            );
            // The next writes become the latest, however often repeated.
            for i in 0..3u8 {
                let region = KEY.write_located(&mut f, &mock_key(), &[i]).unwrap();
                assert_eq!(
                    KEY.read_latest(&mut f, &mock_key()).map(authentic),
                    Ok(Some(vec![i])),
                    "{ctx}: {i}"
                );
                assert_eq!(
                    KEY.read_latest_fail_closed_located(&mut f, &mock_key())
                        .map(authentic_at),
                    Ok(Some((region, vec![i]))),
                    "{ctx}: {i}"
                );
            }
            let mut f = planted(a, b);
            assert_eq!(KEY.replace(&mut f, &mock_key(), b"new"), Ok(()), "{ctx}");
            assert_eq!(
                KEY.read_latest(&mut f, &mock_key()).map(authentic),
                Ok(Some(b"new".to_vec())),
                "{ctx}"
            );
            assert_eq!(
                KEY.holds_in_both(&mut f, &mock_key(), &Stored::Authentic(b"new".to_vec())),
                Ok(true),
                "{ctx}"
            );
            let mut f = planted(a, b);
            KEY.heal(&mut f, &mock_key()).unwrap();
            assert_eq!(
                KEY.read_latest(&mut f, &mock_key()).map(authentic),
                Ok(Some(want.clone())),
                "{ctx}"
            );
            assert_eq!(
                KEY.holds_in_both(&mut f, &mock_key(), &Stored::Authentic(want.to_vec())),
                Ok(true),
                "{ctx}"
            );
        }
    }

    // ---- replace and heal ----

    /// Pairs a replacement can start from, with what they read as.
    fn starting_pairs() -> Vec<(MockFlash, Option<Vec<u8>>)> {
        let mut out: Vec<(MockFlash, Option<Vec<u8>>)> = SEQ_PAIRS
            .iter()
            .map(|&(a, b, want)| (planted(a, b), Some(want.to_vec())))
            .collect();
        out.push((MockFlash::new(), None));
        // A damaged copy next to the record in use, on either side.
        for damaged in [Region::KeyA, Region::KeyB] {
            let mut f = planted(Some(3), Some(3));
            f.corrupt(damaged, HEADER, 0x00);
            let left = if damaged == Region::KeyA { b"b" } else { b"a" };
            out.push((f, Some(left.to_vec())));
        }
        out
    }

    fn copy_of(f: &MockFlash) -> MockFlash {
        let mut c = MockFlash::new();
        assert!(c.restore(&f.snapshot()));
        c
    }

    #[test]
    fn a_replaced_record_is_in_both_copies_and_the_old_one_in_neither() {
        for (i, (mut f, _)) in starting_pairs().into_iter().enumerate() {
            KEY.replace(&mut f, &mock_key(), b"new").unwrap();
            for lost in [Region::KeyA, Region::KeyB] {
                let mut c = copy_of(&f);
                c.erase(lost).unwrap();
                assert_eq!(
                    KEY.read_latest(&mut c, &mock_key()).map(authentic),
                    Ok(Some(b"new".to_vec())),
                    "{i}: {lost:?}"
                );
            }
        }
    }

    // Breaks if replace() touches the copy in use before the new record is
    // confirmed in the other one.
    #[test]
    fn replace_cut_at_any_erase_or_program_leaves_the_old_or_the_new_record() {
        let new = vec![0x5A; 190];
        for (i, (start, old)) in starting_pairs().into_iter().enumerate() {
            let mut whole = copy_of(&start);
            KEY.replace(&mut whole, &mock_key(), &new).unwrap();
            assert_eq!(whole.write_ops(), 4, "erase and one program per copy");
            for cut in 0..whole.write_ops() {
                let mut f = copy_of(&start);
                f.fail_write_after(cut, true);
                let result = KEY.replace(&mut f, &mock_key(), &new);
                let want = if cut < 2 {
                    assert_eq!(result, Err(ReplaceError::NotStored), "{i} {cut}");
                    old.clone()
                } else {
                    assert_eq!(result, Err(ReplaceError::OldCopyRemains), "{i} {cut}");
                    Some(new.clone())
                };
                f.clear_op_faults();
                assert_eq!(
                    KEY.read_latest(&mut f, &mock_key()).map(authentic),
                    Ok(want.clone()),
                    "{i} {cut}"
                );
                KEY.heal(&mut f, &mock_key()).unwrap();
                assert_eq!(
                    KEY.read_latest(&mut f, &mock_key()).map(authentic),
                    Ok(want.clone()),
                    "{i} {cut}"
                );
                if let Some(want) = want {
                    assert_eq!(
                        KEY.holds_in_both(&mut f, &mock_key(), &Stored::Authentic(want.to_vec())),
                        Ok(true),
                        "{i} {cut}"
                    );
                }
            }
        }
    }

    // Breaks if replace() answers Ok without having read back what it claims,
    // or an error claims more than happened.
    #[test]
    fn replace_with_any_one_read_failing_never_overstates() {
        for (i, (start, old)) in starting_pairs().into_iter().enumerate() {
            let mut whole = copy_of(&start);
            KEY.replace(&mut whole, &mock_key(), b"new").unwrap();
            let reads = whole.read_ops();
            for n in 0..reads {
                let mut f = copy_of(&start);
                f.fail_read_after(n);
                let result = KEY.replace(&mut f, &mock_key(), b"new");
                assert!(result.is_err(), "{i}: read {n} of {reads} failed unnoticed");
                let now = KEY.read_latest(&mut f, &mock_key()).map(authentic).unwrap();
                if result == Err(ReplaceError::OldCopyRemains) {
                    assert_eq!(now, Some(b"new".to_vec()), "{i} {n}");
                } else {
                    assert!(now == old || now == Some(b"new".to_vec()), "{i} {n}");
                }
            }
        }
    }

    #[test]
    fn replace_says_which_copy_did_not_take() {
        let mut f = MockFlash::new();
        KEY.replace(&mut f, &mock_key(), b"old").unwrap();
        // The newest record is in KEY_B, so KEY_A is written first.
        f.set_silent_program_drop(Some(Region::KeyA));
        assert_eq!(
            KEY.replace(&mut f, &mock_key(), b"new"),
            Err(ReplaceError::NotStored)
        );
        assert_eq!(
            KEY.read_latest(&mut f, &mock_key()).map(authentic),
            Ok(Some(b"old".to_vec()))
        );
        f.set_silent_program_drop(None);
        KEY.replace(&mut f, &mock_key(), b"old").unwrap();
        f.set_silent_program_drop(Some(Region::KeyB));
        assert_eq!(
            KEY.replace(&mut f, &mock_key(), b"new"),
            Err(ReplaceError::OldCopyRemains)
        );
        assert_eq!(
            KEY.read_latest(&mut f, &mock_key()).map(authentic),
            Ok(Some(b"new".to_vec()))
        );

        // An erase that fails on the second copy leaves the old record there.
        let mut f = MockFlash::new();
        KEY.replace(&mut f, &mock_key(), b"old").unwrap();
        f.fail_write_after(2, false);
        assert_eq!(
            KEY.replace(&mut f, &mock_key(), b"new"),
            Err(ReplaceError::OldCopyRemains)
        );
        assert_eq!(
            KEY.holds_in_both(&mut f, &mock_key(), &Stored::Authentic(b"new".to_vec())),
            Ok(false)
        );
        assert_eq!(KEY.is_mirrored(&mut f, &mock_key()), Ok(false));
        KEY.heal(&mut f, &mock_key()).unwrap();
        assert_eq!(
            KEY.holds_in_both(&mut f, &mock_key(), &Stored::Authentic(b"new".to_vec())),
            Ok(true)
        );
    }

    #[test]
    fn heal_writes_nothing_where_there_is_nothing_to_repair() {
        let mut healthy = MockFlash::new();
        KEY.replace(&mut healthy, &mock_key(), b"key").unwrap();
        let mut damaged = planted(Some(1), Some(2));
        damaged.corrupt(Region::KeyA, HEADER, 0x00);
        damaged.corrupt(Region::KeyB, HEADER, 0x00);
        for mut f in [healthy, MockFlash::new(), damaged] {
            let before = f.snapshot();
            let ops = f.write_ops();
            KEY.heal(&mut f, &mock_key()).unwrap();
            assert_eq!(f.write_ops(), ops);
            assert!(f.snapshot() == before);
        }
    }

    #[test]
    fn heal_never_writes_when_a_copy_cannot_be_read() {
        for region in [Region::KeyA, Region::KeyB] {
            let mut f = planted(Some(1), Some(2));
            f.set_read_fault(Some(region));
            let ops = f.write_ops();
            assert_eq!(KEY.heal(&mut f, &mock_key()), Err(HalError::Flash));
            assert_eq!(f.write_ops(), ops);
        }
    }

    #[test]
    fn a_failed_heal_does_not_change_which_record_is_read() {
        for (a, b, want) in SEQ_PAIRS {
            for cut in 0..2 {
                let mut f = planted(a, b);
                f.fail_write_after(cut, true);
                assert_eq!(
                    KEY.heal(&mut f, &mock_key()),
                    Err(HalError::Flash),
                    "{a:?} {b:?}"
                );
                f.clear_op_faults();
                assert_eq!(
                    KEY.read_latest(&mut f, &mock_key()).map(authentic),
                    Ok(Some(want.to_vec()))
                );
            }
        }
    }

    /// A flash in which programming one key sector damages the other.
    struct Disturbing(MockFlash, Region);

    impl FlashStore for Disturbing {
        fn read(&mut self, region: Region, buf: &mut [u8]) -> Result<(), HalError> {
            self.0.read(region, buf)
        }
        fn erase(&mut self, region: Region) -> Result<(), HalError> {
            self.0.erase(region)
        }
        fn program(&mut self, region: Region, offset: usize, page: &[u8]) -> Result<(), HalError> {
            if region == self.1 {
                self.0.corrupt(KEY.peer(region), HEADER, 0x00);
            }
            self.0.program(region, offset, page)
        }
        fn unique_id(&self) -> [u8; 8] {
            self.0.unique_id()
        }
        fn device_secret(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, HalError> {
            self.0.device_secret()
        }
    }

    // Breaks if replace() trusts the second write's own read-back and does not
    // look at the first copy again.
    #[test]
    fn a_second_write_that_damages_the_first_copy_is_not_reported_as_done() {
        let mut inner = MockFlash::new();
        KEY.replace(&mut inner, &mock_key(), b"old").unwrap();
        // The newest record is in KEY_B, so KEY_B is the second copy written.
        let mut f = Disturbing(inner, Region::KeyB);
        assert_eq!(
            KEY.replace(&mut f, &mock_key(), b"new"),
            Err(ReplaceError::OldCopyRemains)
        );
        assert_eq!(
            KEY.read_latest(&mut f, &mock_key()).map(authentic),
            Ok(Some(b"new".to_vec()))
        );
    }

    /// Writes, replacements and repairs with faults struck at random: what is
    /// read is never older than the last write that reported success.
    #[test]
    fn random_faults_never_roll_back_an_acknowledged_write() {
        let mut rng = MockEntropy::new(0x5EED);
        let mut pick = move |below: u32| {
            let mut b = [0u8; 4];
            rng.fill_raw(&mut b).unwrap();
            u32::from_be_bytes(b) % below
        };
        let (mut successes, mut other) = (0, 0);
        for run in 0..40u32 {
            // Start some runs just below the wrap.
            let mut f = MockFlash::new();
            let start = if run % 2 == 0 { 0 } else { u32::MAX - 6 };
            write_record(
                &mut f,
                &mock_key(),
                Region::KeyA,
                start,
                &0u32.to_be_bytes(),
            )
            .unwrap();
            let mut acked = 0u32;
            for n in 1..=200u32 {
                f.clear_op_faults();
                f.set_silent_program_drop(None);
                match pick(5) {
                    0 => f.fail_write_after(pick(5) as usize, pick(2) == 0),
                    1 => f.fail_read_after(pick(12) as usize),
                    2 => f.set_silent_program_drop(Some(if pick(2) == 0 {
                        Region::KeyA
                    } else {
                        Region::KeyB
                    })),
                    _ => {}
                }
                let payload = n.to_be_bytes();
                let ok = match pick(3) {
                    0 => KEY.write(&mut f, &mock_key(), &payload).is_ok(),
                    1 => KEY.replace(&mut f, &mock_key(), &payload).is_ok(),
                    _ => {
                        // A repair acknowledges no write, so a failed one is
                        // judged only by what is read afterwards.
                        KEY.heal(&mut f, &mock_key()).ok();
                        false
                    }
                };
                if ok {
                    acked = n;
                    successes += 1;
                } else {
                    other += 1;
                }
                f.clear_op_faults();
                let now = KEY
                    .read_latest(&mut f, &mock_key())
                    .map(authentic)
                    .unwrap()
                    .expect("a record is left");
                let now = u32::from_be_bytes(now.try_into().unwrap());
                assert!(
                    now >= acked && now <= n,
                    "run {run}, step {n}: {now} < {acked}"
                );
            }
        }
        assert!(successes > 1000 && other > 1000, "{successes} {other}");
    }
}
