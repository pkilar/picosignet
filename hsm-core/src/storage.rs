//! Power-fail-safe flash storage.
//!
//! Structured records — [`DeviceConfig`], [`KeyBlob`], and the dispatcher's
//! trusted-time-floor payload — each live in an A/B sector pair. A record is
//! `magic | version | seq | len | payload | crc32`; writes always target the
//! *lower-seq* copy with `seq = max+1`, so the most recent valid record
//! survives an interruption mid-write. Reads pick the highest-seq copy whose
//! CRC validates.
//!
//! The PIN attempt counter ([`crate::pin`]) uses the `PinCounter` sector
//! directly with a bit-clear tick scheme and is handled there.

use alloc::vec;
use alloc::vec::Vec;
use crc::{Crc, CRC_32_ISO_HDLC};

use crate::hal::{FlashStore, HalError, Region, PAGE_LEN, SECTOR_LEN};

/// Record magic: ASCII "UHSM".
const MAGIC: [u8; 4] = *b"UHSM";
/// Record schema version. v2 moved the Argon2 salt out of [`DeviceConfig`] and
/// into [`KeyBlob`] so the wrapped seed and the salt that derives its KEK commit
/// as a single atomic record (a v1 split could strand the key on a torn write
/// during PIN rotation). v1 records are rejected by the version check.
const VERSION: u16 = 2;
/// Header bytes preceding the payload: magic(4) + version(2) + seq(4) + len(2).
const HEADER: usize = 12;

const CRC32: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);

/// Bytes a record with `payload_len` bytes of payload occupies in its sector.
pub const fn record_len(payload_len: usize) -> usize {
    HEADER + payload_len + 4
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

    /// Read the highest-seq valid record across both copies. Returns the
    /// payload bytes, or `None` if neither copy holds a valid record.
    pub fn read_latest<F: FlashStore>(&self, f: &mut F) -> Result<Option<Vec<u8>>, HalError> {
        let ra = read_record(f, self.a)?;
        let rb = read_record(f, self.b)?;
        Ok(match (ra, rb) {
            (None, None) => None,
            (Some((_, p)), None) => Some(p),
            (None, Some((_, p))) => Some(p),
            (Some((sa, pa)), Some((sb, pb))) => {
                if sa >= sb {
                    Some(pa)
                } else {
                    Some(pb)
                }
            }
        })
    }

    /// Read the latest valid record while distinguishing a genuinely erased
    /// pair from corrupt/non-record data. A valid copy still wins over an
    /// invalid peer (the expected torn-write recovery case), but if neither
    /// copy is valid, only two fully erased sectors count as `None`.
    pub fn read_latest_fail_closed<F: FlashStore>(
        &self,
        f: &mut F,
    ) -> Result<Option<Vec<u8>>, HalError> {
        Ok(self
            .read_latest_fail_closed_located(f)?
            .map(|(_, payload)| payload))
    }

    /// [`Self::read_latest_fail_closed`], also naming the copy the record came
    /// from, for callers that keep more state in the rest of that sector.
    pub fn read_latest_fail_closed_located<F: FlashStore>(
        &self,
        f: &mut F,
    ) -> Result<Option<(Region, Vec<u8>)>, HalError> {
        let ra = read_record_state(f, self.a)?;
        let rb = read_record_state(f, self.b)?;
        match (ra, rb) {
            (RecordState::Valid(sa, pa), RecordState::Valid(sb, pb)) => {
                if sa >= sb {
                    Ok(Some((self.a, pa)))
                } else {
                    Ok(Some((self.b, pb)))
                }
            }
            (RecordState::Valid(_, payload), _) => Ok(Some((self.a, payload))),
            (_, RecordState::Valid(_, payload)) => Ok(Some((self.b, payload))),
            (RecordState::Erased, RecordState::Erased) => Ok(None),
            _ => Err(HalError::Flash),
        }
    }

    /// Whether each copy holds either a CRC-valid record or nothing (fully
    /// erased). A torn or corrupted copy makes this false even when the other
    /// copy still serves reads: the pair has lost its redundancy.
    pub fn copies_intact<F: FlashStore>(&self, f: &mut F) -> Result<bool, HalError> {
        for region in [self.a, self.b] {
            if let RecordState::Invalid = read_record_state(f, region)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Write `payload` as a new record with `seq = max(existing)+1`, targeting
    /// the copy with the lower current seq so the newest prior record is
    /// preserved until this write completes.
    pub fn write<F: FlashStore>(&self, f: &mut F, payload: &[u8]) -> Result<(), HalError> {
        self.write_located(f, payload).map(|_| ())
    }

    /// [`Self::write`], returning the copy that now holds the record.
    pub fn write_located<F: FlashStore>(
        &self,
        f: &mut F,
        payload: &[u8],
    ) -> Result<Region, HalError> {
        let sa = read_record(f, self.a)?.map(|(s, _)| s);
        let sb = read_record(f, self.b)?.map(|(s, _)| s);
        let max_seq = core::cmp::max(sa.unwrap_or(0), sb.unwrap_or(0));
        let new_seq = max_seq.wrapping_add(1);

        // Target the lower-seq (or missing) copy. Missing counts as seq 0.
        let target = if sa.unwrap_or(0) <= sb.unwrap_or(0) {
            self.a
        } else {
            self.b
        };
        write_record(f, target, new_seq, payload)?;
        Ok(target)
    }

    /// Erase both copies (factory reset).
    pub fn erase_both<F: FlashStore>(&self, f: &mut F) -> Result<(), HalError> {
        f.erase(self.a)?;
        f.erase(self.b)
    }
}

enum RecordState {
    Erased,
    Valid(u32, Vec<u8>),
    Invalid,
}

fn read_record_state<F: FlashStore>(f: &mut F, region: Region) -> Result<RecordState, HalError> {
    let mut buf = vec![0u8; SECTOR_LEN];
    f.read(region, &mut buf)?;
    if buf.iter().all(|&byte| byte == 0xFF) {
        Ok(RecordState::Erased)
    } else if let Some((seq, payload)) = parse_record(&buf) {
        Ok(RecordState::Valid(seq, payload))
    } else {
        Ok(RecordState::Invalid)
    }
}

/// Parse the record in `region`, returning `(seq, payload)` if magic, version,
/// bounds, and CRC all validate.
fn read_record<F: FlashStore>(
    f: &mut F,
    region: Region,
) -> Result<Option<(u32, Vec<u8>)>, HalError> {
    let mut buf = vec![0u8; SECTOR_LEN];
    f.read(region, &mut buf)?;
    Ok(parse_record(&buf))
}

fn parse_record(sector: &[u8]) -> Option<(u32, Vec<u8>)> {
    if sector.len() < HEADER + 4 {
        return None;
    }
    if sector[0..4] != MAGIC {
        return None;
    }
    let version = u16::from_be_bytes([sector[4], sector[5]]);
    if version != VERSION {
        return None;
    }
    let seq = u32::from_be_bytes([sector[6], sector[7], sector[8], sector[9]]);
    let len = u16::from_be_bytes([sector[10], sector[11]]) as usize;
    let end = HEADER + len;
    if end + 4 > sector.len() {
        return None;
    }
    let stored = u32::from_be_bytes([
        sector[end],
        sector[end + 1],
        sector[end + 2],
        sector[end + 3],
    ]);
    if CRC32.checksum(&sector[..end]) != stored {
        return None;
    }
    Some((seq, sector[HEADER..end].to_vec()))
}

fn write_record<F: FlashStore>(
    f: &mut F,
    region: Region,
    seq: u32,
    payload: &[u8],
) -> Result<(), HalError> {
    let total = HEADER + payload.len() + 4;
    if total > SECTOR_LEN {
        return Err(HalError::OutOfRange);
    }
    let mut sector = vec![0xFFu8; SECTOR_LEN];
    sector[0..4].copy_from_slice(&MAGIC);
    sector[4..6].copy_from_slice(&VERSION.to_be_bytes());
    sector[6..10].copy_from_slice(&seq.to_be_bytes());
    sector[10..12].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    sector[HEADER..HEADER + payload.len()].copy_from_slice(payload);
    let crc = CRC32.checksum(&sector[..HEADER + payload.len()]);
    let end = HEADER + payload.len();
    sector[end..end + 4].copy_from_slice(&crc.to_be_bytes());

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
    let mut readback = vec![0u8; SECTOR_LEN];
    f.read(region, &mut readback)?;
    if readback != sector {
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
        Some(DeviceConfig {
            mode,
            argon2: Argon2Params {
                m_cost,
                t_cost,
                parallelism,
            },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testhal::MockFlash;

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
        assert_eq!(CONFIG.read_latest(&mut f).unwrap(), None);
        CONFIG.write(&mut f, b"first").unwrap();
        assert_eq!(
            CONFIG.read_latest(&mut f).unwrap().as_deref(),
            Some(&b"first"[..])
        );
        CONFIG.write(&mut f, b"second").unwrap();
        assert_eq!(
            CONFIG.read_latest(&mut f).unwrap().as_deref(),
            Some(&b"second"[..])
        );
        CONFIG.write(&mut f, b"third").unwrap();
        assert_eq!(
            CONFIG.read_latest(&mut f).unwrap().as_deref(),
            Some(&b"third"[..])
        );
    }

    #[test]
    fn write_that_does_not_stick_is_an_error() {
        let mut f = MockFlash::new();
        CONFIG.write(&mut f, b"first").unwrap();
        // The next write targets copy B; make the chip ignore it.
        f.set_silent_program_drop(Some(Region::ConfigB));
        assert_eq!(CONFIG.write(&mut f, b"second"), Err(HalError::Flash));
        // The previous record is still the latest.
        assert_eq!(
            CONFIG.read_latest(&mut f).unwrap().as_deref(),
            Some(&b"first"[..])
        );
    }

    #[test]
    fn time_floor_uses_the_same_power_fail_safe_records() {
        let mut f = MockFlash::new();
        TIME_FLOOR
            .write(&mut f, &1_700_000_000i64.to_be_bytes())
            .unwrap();
        assert_eq!(
            TIME_FLOOR.read_latest(&mut f).unwrap().as_deref(),
            Some(&1_700_000_000i64.to_be_bytes()[..])
        );
    }

    #[test]
    fn fail_closed_read_distinguishes_erased_from_invalid_records() {
        let mut f = MockFlash::new();
        assert_eq!(TIME_FLOOR.read_latest_fail_closed(&mut f).unwrap(), None);

        f.corrupt(Region::TimeA, 0, 0x00);
        assert_eq!(
            TIME_FLOOR.read_latest_fail_closed(&mut f),
            Err(HalError::Flash)
        );
    }

    #[test]
    fn fail_closed_read_recovers_from_one_invalid_copy() {
        let mut f = MockFlash::new();
        TIME_FLOOR.write(&mut f, b"old").unwrap();
        TIME_FLOOR.write(&mut f, b"new").unwrap();
        f.corrupt(Region::TimeB, HEADER, 0x00);
        assert_eq!(
            TIME_FLOOR
                .read_latest_fail_closed(&mut f)
                .unwrap()
                .as_deref(),
            Some(&b"old"[..])
        );
    }

    #[test]
    fn ab_survives_corrupt_newer_copy() {
        // Simulate a torn write: newest copy corrupted, older valid copy remains.
        let mut f = MockFlash::new();
        CONFIG.write(&mut f, b"good-old").unwrap(); // seq1 -> A
        CONFIG.write(&mut f, b"good-new").unwrap(); // seq2 -> B
                                                    // Corrupt B (the higher-seq copy) by flipping a payload byte.
        f.corrupt(Region::ConfigB, HEADER, 0xFF);
        // read_latest must fall back to the valid older A copy.
        assert_eq!(
            CONFIG.read_latest(&mut f).unwrap().as_deref(),
            Some(&b"good-old"[..])
        );
    }

    #[test]
    fn corruption_at_every_offset_never_panics() {
        // Power-fail fuzzing: corrupting any single byte must yield a clean
        // None/older-copy result, never a panic or out-of-bounds.
        for off in 0..(HEADER + 5 + 4) {
            let mut f = MockFlash::new();
            CONFIG.write(&mut f, b"hello").unwrap();
            f.corrupt(Region::ConfigA, off, 0x00);
            f.corrupt(Region::ConfigA, off, 0xFF);
            let _ = CONFIG.read_latest(&mut f).unwrap();
        }
    }
}
