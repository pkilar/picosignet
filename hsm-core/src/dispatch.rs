//! The request dispatcher and device session — the single entry point
//! [`Hsm::process_line`].
//!
//! `Hsm` owns the HAL, the DRBG, the wall clock, and the in-RAM session
//! (loaded CA key, cached wrapping key, cached config). It parses one
//! newline-delimited JSON request, enforces the exactly-one-variant rule,
//! routes to a handler, and serializes the response. Signer-path failures
//! produce a top-level `{"error": ...}` exactly as cerberus does; management
//! failures stay inside the `hsm` envelope as a structured error.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rand_core::Rng;
use zeroize::Zeroizing;

use crate::cert::{build_certificate, CertParams};
use crate::clock::Clock;
use crate::hal::{EntropySource, FlashStore, HalError, Monotonic};
use crate::keys::{self, authorized_line, CaKey, CaPublicKey};
use crate::metrics;
use crate::pin;
use crate::proto::*;
use crate::rng::Drbg;
use crate::state::DeviceState;
use crate::storage::{
    self, AbPair, Argon2Params, DeviceConfig, KeyAlg, KeyBlob, Mode, RecordKey, ReplaceError,
    Stored, WrapType,
};
use crate::timefloor::{self, TimeFloor};
use crate::validate::validate;
use crate::wrap::{dev_kek, kdf_can_run, pin_kek, unwrap_stored, wrap_secret};
use crate::FW_VERSION;

/// Default Argon2id work factors for production init. `m_cost` is in KiB;
/// 256 KiB fits the RP2350's 512 KiB SRAM inside the firmware's 384 KiB heap
/// alongside the JSON buffers — 4x the memory hardness of the earlier 64 KiB
/// setting. `t_cost` = 23 targets ≈1 s of Argon2 compute per guess on the
/// 150 MHz Cortex-M33: an unlock at the earlier `t_cost` = 14 measured
/// 0.63 s end to end on an RP2350, about 43 ms per pass with the host round
/// trip included. The value is persisted, so a device's cost is fixed at
/// init time and devices initialized before a change keep their own. Note
/// the offline story no longer rests on Argon2 alone: the KEK is also bound
/// to the on-die OTP secret (see `crate::wrap`), so an attacker with only a
/// flash dump has nothing to brute-force against.
const DEFAULT_ARGON: Argon2Params = Argon2Params {
    m_cost: 256,
    t_cost: 23,
    parallelism: 1,
};
// A config is only read back if its work factors are within these bounds.
const _: () = assert!(DEFAULT_ARGON.usable());

const PIN_MIN: usize = 6;
const PIN_MAX: usize = 64;
const MAX_ENTROPY_HEX: usize = 1024;
const CA_COMMENT: &str = "picosignet-ca";

/// What a successful PIN verification recovers: the key record (whose salt
/// derived `kek`), the CA secret it wraps, and the KEK.
struct Unlocked {
    blob: KeyBlob,
    secret: Zeroizing<Vec<u8>>,
    kek: Zeroizing<[u8; 32]>,
}

/// The CA key named by the stored key record. Readable while locked: the
/// public half is stored in the clear, and the record's tag covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredCa {
    /// The P-384 CA public key.
    P384(CaPublicKey),
    /// An Ed25519 key written by earlier firmware. The device still unlocks
    /// it and changes its PIN, so it can be rotated, but never signs with it or
    /// serves its public key.
    LegacyEd25519,
    /// A version 2 key record that has not been unwrapped since boot. Nothing
    /// vouches for its content, so none of it is reported.
    Unverified,
}

impl StoredCa {
    /// As [`Self::from_blob`], for a record just read from flash.
    fn from_record(record: &Stored<KeyBlob>) -> Option<StoredCa> {
        match record {
            Stored::Authentic(kb) => StoredCa::from_blob(kb),
            Stored::Legacy(_) => Some(StoredCa::Unverified),
        }
    }

    /// `None` only if a P-384 record's public key has the wrong length, which
    /// [`KeyBlob::from_bytes`] already rules out.
    fn from_blob(kb: &KeyBlob) -> Option<StoredCa> {
        Some(match kb.alg {
            KeyAlg::P384 => StoredCa::P384(kb.pubkey.as_slice().try_into().ok()?),
            KeyAlg::Ed25519 => StoredCa::LegacyEd25519,
        })
    }

    fn key_type(self) -> Option<&'static str> {
        match self {
            StoredCa::P384(_) => Some(keys::KEY_TYPE),
            StoredCa::LegacyEd25519 => Some("ssh-ed25519"),
            StoredCa::Unverified => None,
        }
    }
}

/// The unlocked CA key.
enum LiveCa {
    P384(CaKey),
    /// The stored key is a legacy Ed25519 one. Unlocking it enables only
    /// rotation (`generateKey` with `force`) and `changePin`; the secret is
    /// not kept.
    LegacyEd25519,
}

/// Rebuild the live CA from a key record and its unwrapped secret. `None` if
/// the secret is not a valid key or not the one the record's public key names.
/// Only the device writes records and the AEAD authenticates them, so that
/// would be a firmware bug; the key must not be used then.
fn live_ca(blob: &KeyBlob, secret: &[u8]) -> Option<LiveCa> {
    match blob.alg {
        KeyAlg::Ed25519 => Some(LiveCa::LegacyEd25519),
        KeyAlg::P384 => {
            let ca = CaKey::from_secret(secret)?;
            (ca.public_bytes().as_slice() == blob.pubkey.as_slice()).then_some(LiveCa::P384(ca))
        }
    }
}

/// Refusal for every use of a legacy Ed25519 CA key except rotation.
const LEGACY_KEY_MSG: &str = "the CA key is Ed25519, which this firmware no longer signs with; \
     unlock and rotate it with hsm.generateKey (force: true), then trust the new CA public key";

/// Refusal for anything taken from a key record nothing has vouched for.
const UNVERIFIED_KEY_MSG: &str = "the stored key record is from earlier firmware and is not \
     authenticated; unlock once so the records can be migrated";

// Management error codes (kept in lockstep with docs/PROTOCOL.md).
const ERR_BAD_REQUEST: &str = "ERR_BAD_REQUEST";
const ERR_ALREADY_INIT: &str = "ERR_ALREADY_INIT";
const ERR_NOT_INIT: &str = "ERR_NOT_INIT";
const ERR_NO_KEY: &str = "ERR_NO_KEY";
const ERR_KEY_EXISTS: &str = "ERR_KEY_EXISTS";
const ERR_LEGACY_KEY: &str = "ERR_LEGACY_KEY";
const ERR_LOCKED: &str = "ERR_LOCKED";
const ERR_BAD_PIN: &str = "ERR_BAD_PIN";
const ERR_LOCKED_OUT: &str = "ERR_LOCKED_OUT";
const ERR_BAD_MODE: &str = "ERR_BAD_MODE";
const ERR_ENTROPY: &str = "ERR_ENTROPY";
const ERR_FLASH: &str = "ERR_FLASH";
const ERR_BUSY: &str = "ERR_BUSY";
const ERR_INTERNAL: &str = "ERR_INTERNAL";
const ERR_RECOVERY_BOOT: &str = "ERR_RECOVERY_BOOT";

/// Most bytes of serde's description of a rejected line that the reply repeats.
const MAX_PARSE_DETAIL: usize = 256;

/// The device session and dispatcher.
pub struct Hsm<E: EntropySource, M: Monotonic, F: FlashStore> {
    entropy: E,
    mono: M,
    flash: F,
    drbg: Drbg,
    /// Authenticates the flash records; `None` without a device secret.
    record_key: Option<RecordKey>,
    clock: Clock,
    state: DeviceState,
    config: Option<DeviceConfig>,
    /// Live CA key (present in DevReady-with-key and ProdReady).
    ca: Option<LiveCa>,
    /// The stored CA key, cached from the (clear) record so `getPublicKey`
    /// and `status` work while locked.
    stored_ca: Option<StoredCa>,
    /// The key-encryption key for wrapping *new* keys: the dev KEK in dev mode,
    /// or the Argon2id(PIN) KEK cached after a successful prod unlock.
    wrap_kek: Option<Zeroizing<[u8; 32]>>,
    /// The Argon2 salt matching `wrap_kek` (prod only), so `generateKey` can
    /// re-wrap a rotated seed into a self-consistent blob without the PIN.
    wrap_salt: Option<[u8; 16]>,
    /// Absolute monotonic deadline for the next PIN attempt. Failures in this
    /// boot set it relative to their actual time; boot reconstructs it from
    /// the persisted counter so a reset cannot skip a pending delay.
    pin_backoff_until_ms: u64,
    /// The last attempt to repair the key record's second copy failed.
    key_heal_failed: bool,
    /// Cross-reboot lower bound on wall-clock time; see [`crate::timefloor`].
    time_floor: Option<TimeFloor>,
    /// Set when the persistent trusted-time state could not be read or decoded.
    /// `setTime` fails closed until a clean boot or successful factory reset.
    trusted_time_floor_unavailable: bool,
    /// Physical recovery capability sampled once by firmware during boot.
    physical_recovery_authorized: bool,
    /// Firmware-reported free heap (0 when unknown, e.g. in the simulator).
    heap_free: u64,
    /// Firmware-reported security posture (all false in the simulator):
    /// glitch detectors armed, bootrom secure-boot enforcement, and whether
    /// the last reset was a glitch-detector trigger.
    glitch_armed: bool,
    secure_boot: bool,
    glitch_reset: bool,
    /// Set by `rebootBootloader`; the firmware reboots into BOOTSEL after
    /// flushing the response. Ignored by the simulator.
    reboot_requested: bool,
}

impl<E: EntropySource, M: Monotonic, F: FlashStore> Hsm<E, M, F> {
    /// Boot: seed the DRBG (best effort) and load persisted state from flash.
    /// Boot does not fail on entropy trouble — only operations that need
    /// randomness do, via [`Self::prepare_keygen_entropy`].
    pub fn boot(mut entropy: E, mono: M, flash: F) -> Self {
        let mut drbg = Drbg::new();
        let _ = drbg.seed(&mut entropy); // failure deferred to keygen/sign
        let mut hsm = Hsm {
            entropy,
            mono,
            flash,
            drbg,
            record_key: None,
            clock: Clock::new(),
            state: DeviceState::Uninitialized,
            config: None,
            ca: None,
            stored_ca: None,
            wrap_kek: None,
            wrap_salt: None,
            pin_backoff_until_ms: 0,
            key_heal_failed: false,
            time_floor: None,
            trusted_time_floor_unavailable: false,
            physical_recovery_authorized: false,
            heap_free: 0,
            glitch_armed: false,
            secure_boot: false,
            glitch_reset: false,
            reboot_requested: false,
        };
        hsm.load_from_flash();
        hsm
    }

    /// Consume a pending reboot-to-bootloader request (firmware calls this after
    /// sending each response; returns true exactly once per request).
    pub fn take_reboot_requested(&mut self) -> bool {
        core::mem::replace(&mut self.reboot_requested, false)
    }

    /// Latch the physical recovery gesture sampled by firmware during boot.
    /// This capability must never be derived from a wire request.
    ///
    /// A recovery boot is for recovery only: a loaded signer is dropped, and
    /// while the latch is set no key is unlocked or loaded to sign with.
    pub fn set_physical_recovery_authorized(&mut self, authorized: bool) {
        self.physical_recovery_authorized = authorized;
        if authorized {
            // The dev wrapping key stays: `generateKey` needs it, and it
            // signs nothing.
            self.ca = None;
            if self.state == DeviceState::ProdReady {
                self.drop_live_secrets();
                self.state = DeviceState::ProdLocked;
            }
        }
    }

    /// Forget every secret held in RAM ahead of a reboot into the USB
    /// bootloader, in every mode: the CA key, the wrapping key, the record key
    /// (derived again if it is used again) and the DRBG state (reseeded from
    /// hardware likewise). Persistent state is not touched.
    ///
    /// The reboot itself is the firmware's job and may not happen: a transport
    /// reset cancels a pending one, and [`Self::relock_on_transport_reset`]
    /// then reads the records from flash again, as a boot would. Once the
    /// firmware has taken the request ([`Self::take_reboot_requested`])
    /// nothing is reloaded.
    pub fn prepare_for_bootloader(&mut self) {
        self.drop_live_secrets();
        if self.state == DeviceState::ProdReady {
            self.state = DeviceState::ProdLocked;
        }
        // Dropping the old key and generator wipes them.
        self.record_key = None;
        self.drbg = Drbg::new();
    }

    /// Update the firmware's free-heap figure (surfaced in metrics/status).
    pub fn set_heap_free(&mut self, bytes: u64) {
        self.heap_free = bytes;
    }

    /// Report the firmware's security posture (surfaced in `status`).
    pub fn set_security_flags(
        &mut self,
        glitch_armed: bool,
        secure_boot: bool,
        glitch_reset: bool,
    ) {
        self.glitch_armed = glitch_armed;
        self.secure_boot = secure_boot;
        self.glitch_reset = glitch_reset;
    }

    /// Current state (for tests and firmware status LEDs).
    pub fn state(&self) -> DeviceState {
        self.state
    }

    /// Recommended-reseed hint for the firmware loop.
    pub fn drbg_should_reseed(&self) -> bool {
        self.drbg.since_reseed() >= crate::rng::RESEED_INTERVAL
    }

    /// Reseed the DRBG from hardware entropy (firmware may call periodically).
    pub fn reseed(&mut self) -> Result<(), HalError> {
        self.drbg.reseed(&mut self.entropy)
    }

    /// Fold supplementary entropy (e.g. boot-time SRAM startup noise) into the
    /// DRBG pool. Additive only — never a substitute for the health-checked
    /// hardware source.
    pub fn mix_entropy(&mut self, bytes: &[u8]) {
        self.drbg.mix_host(bytes);
    }

    /// Derive the record key if it is not held: at boot, and after
    /// [`Self::prepare_for_bootloader`] wiped it.
    fn ensure_record_key(&mut self) {
        if self.record_key.is_none() {
            if let Ok(secret) = self.flash.device_secret() {
                self.record_key = Some(RecordKey::derive(&secret));
            }
        }
    }

    fn load_from_flash(&mut self) {
        self.ensure_record_key();
        self.load_time_floor();
        self.load_records();
    }

    /// The stored time floor. Without the record key only an erased pair can
    /// be told apart. A version 2 floor is refused on a device whose key
    /// record or config is version 3: the floor is migrated before either, so
    /// it was planted.
    fn read_time_floor(&mut self) -> Result<Option<TimeFloor>, HalError> {
        let Some(key) = self.record_key.as_ref() else {
            return match storage::TIME_FLOOR.both_erased(&mut self.flash)? {
                true => Ok(None),
                false => Err(HalError::Secret),
            };
        };
        let floor = TimeFloor::load(&mut self.flash, &self.mono, key)?;
        if floor.is_some_and(|tf| tf.is_legacy()) {
            // Both pairs, not the key alone: a version 2 record in the key
            // pair says nothing about where the floor came from.
            for pair in [storage::KEY, storage::CONFIG] {
                let record = pair.read_latest(&mut self.flash, key)?;
                if matches!(record, Some(Stored::Authentic(_))) {
                    return Err(HalError::Flash);
                }
            }
        }
        Ok(floor)
    }

    fn load_time_floor(&mut self) {
        match self.read_time_floor() {
            Ok(floor) => {
                self.time_floor = floor;
                self.trusted_time_floor_unavailable = false;
            }
            Err(_) => {
                self.time_floor = None;
                self.trusted_time_floor_unavailable = true;
            }
        }
    }

    /// Take the device state from the config, key and PIN-counter records, at
    /// boot or after a flash operation that left it unknown what they hold,
    /// then repair the key record's second copy. Any unlocked session ends.
    fn load_records(&mut self) {
        self.ensure_record_key();
        self.load_state();
        self.heal_key_record();
    }

    /// Make both copies of the key record hold the one in use, so that no older
    /// key or PIN is left to fall back to. It copies bytes, needs no PIN and
    /// never changes which record is read; a failure is left for the next
    /// reload, and `selfTest` reports it.
    fn heal_key_record(&mut self) {
        // A key that is due to be wiped is not copied.
        let wipe_due =
            self.state == DeviceState::LockedOut && self.config.is_some_and(|c| c.wipe_on_lockout);
        self.key_heal_failed = !wipe_due
            && self
                .record_key
                .as_ref()
                .is_some_and(|key| storage::KEY.heal(&mut self.flash, key).is_err());
    }

    /// The config and key records in use.
    #[allow(clippy::type_complexity)] // the two records and their marks
    fn read_records(
        &mut self,
    ) -> Result<(Option<Stored<DeviceConfig>>, Option<Stored<KeyBlob>>), HalError> {
        let Some(key) = self.record_key.as_ref() else {
            // Version 3 records cannot be checked without the device secret,
            // so only erased flash reads as a blank device.
            for pair in [storage::CONFIG, storage::KEY, storage::TIME_FLOOR] {
                if !pair.both_erased(&mut self.flash)? {
                    return Err(HalError::Secret);
                }
            }
            return Ok((None, None));
        };
        let cfg = read_decoded(
            &mut self.flash,
            key,
            storage::CONFIG,
            DeviceConfig::from_bytes,
        )?;
        let keyblob = read_decoded(&mut self.flash, key, storage::KEY, KeyBlob::from_bytes)?;
        // The migration writes the config before the key, so a version 2
        // config next to a version 3 key was planted.
        if matches!(
            (&cfg, &keyblob),
            (Some(Stored::Legacy(_)), Some(Stored::Authentic(_)))
        ) {
            return Err(HalError::Flash);
        }
        Ok((cfg, keyblob))
    }

    fn load_state(&mut self) {
        // Only two erased copies mean "absent". A read error or a record that
        // does not decode must not look like an uninitialized device (which
        // accepts `init`) or like a key-less one.
        let Ok((cfg, keyblob)) = self.read_records() else {
            self.enter_storage_fault();
            return;
        };
        let cfg = cfg.map(Stored::into_content);
        let stored_ca = match keyblob.as_ref().map(StoredCa::from_record) {
            None => None,
            Some(Some(stored)) => Some(stored),
            Some(None) => {
                self.enter_storage_fault();
                return;
            }
        };
        self.stored_ca = stored_ca;
        // The salt lives in the key blob (v2); a cached KEK is only meaningful
        // alongside it. Both are re-established below per mode.
        self.wrap_salt = None;

        match cfg {
            None => {
                self.config = None;
                self.state = DeviceState::Uninitialized;
                self.ca = None;
                self.wrap_kek = None;
                self.pin_backoff_until_ms = 0;
            }
            Some(c) => {
                self.config = Some(c);
                match c.mode {
                    Mode::Dev => {
                        self.state = DeviceState::DevReady;
                        self.pin_backoff_until_ms = 0;
                        self.drop_live_secrets();
                        // No OTP secret => no KEK: the device stays DevReady
                        // for status purposes but cannot load or wrap a key
                        // (fail closed; status reports otpSecret:false).
                        if let Ok(secret) = self.flash.device_secret() {
                            let kek = dev_kek(&secret);
                            match keyblob {
                                Some(kb) if !self.physical_recovery_authorized => {
                                    if let Ok(secret) = unwrap_stored(&kek, &kb) {
                                        self.ca = live_ca(kb.content(), &secret);
                                        if let Stored::Legacy(blob) = &kb {
                                            self.migrate_records(blob, &secret, &kek);
                                        }
                                    }
                                }
                                // No key to protect: the config is migrated as
                                // it is. A failure is left for the next boot.
                                None if self.guards_hold_legacy() => {
                                    self.migrate_guards();
                                }
                                _ => {}
                            }
                            self.wrap_kek = Some(kek);
                        }
                    }
                    Mode::Prod => {
                        self.drop_live_secrets();
                        // An unreadable counter must not read as zero attempts:
                        // that would hide a lockout.
                        let Ok(attempts) = pin::count(&mut self.flash) else {
                            self.enter_storage_fault();
                            return;
                        };
                        self.pin_backoff_until_ms = if attempts > 0 {
                            (self.mono.now_micros() / 1000)
                                .saturating_add(
                                    pin::backoff_ms(attempts.saturating_sub(1) as u32) as u64
                                )
                        } else {
                            0
                        };
                        // Spent budget means locked out whether or not the key
                        // survived: wipe-on-lockout erases it, and that device
                        // must not come back as an ordinary prodLocked one.
                        if attempts >= c.max_retries as usize {
                            self.enter_locked_out();
                            self.wipe_key_after_lockout();
                        } else {
                            self.state = DeviceState::ProdLocked;
                        }
                    }
                }
            }
        }
    }

    /// Process one request line (no trailing newline) and return the response
    /// bytes (also no trailing newline — the transport frames it).
    pub fn process_line(&mut self, line: &[u8]) -> Vec<u8> {
        self.ensure_record_key();
        self.save_time_floor_uptime();
        let resp = self.handle(line);
        encode(&resp)
    }

    fn handle(&mut self, line: &[u8]) -> Response {
        // Only a JSON object is a request. serde's derived `Deserialize` would
        // also fill `Request` from a JSON array by field position, and a front
        // end that inspects requests by key, such as the bridge's management
        // firewall, would not see an `hsm` command hidden in one.
        let first = line
            .iter()
            .copied()
            .find(|&b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
        if first != Some(b'{') {
            return Response::error("json.Unmarshal failed: request must be a JSON object");
        }
        let Body { args: req, unknown } = match parse_request(line) {
            Ok(r) => r,
            Err(e) => {
                let detail = cut(e.to_string(), MAX_PARSE_DETAIL);
                return Response::error(format!("json.Unmarshal failed: {detail}"));
            }
        };
        // Refused before anything is looked at: a key beside the variants is a
        // misplaced or misspelt one, never something to skip.
        if let Some(name) = unknown {
            return Response::error(format!("invalid request: unknown field {name}"));
        }

        let n = [
            req.load_key_signer.is_some(),
            req.sign_ssh_key.is_some(),
            req.ping.is_some(),
            req.get_enclave_metrics.is_some(),
            req.hsm.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if n > 1 {
            return Response::error("multiple request variants set; expected exactly one");
        }

        let unknown = [
            req.load_key_signer
                .as_ref()
                .and_then(|r| r.unknown.as_deref()),
            req.sign_ssh_key.as_ref().and_then(|r| r.unknown.as_deref()),
            req.ping.as_ref().and_then(|r| r.unknown.as_deref()),
            req.get_enclave_metrics
                .as_ref()
                .and_then(|r| r.unknown.as_deref()),
        ];
        if let Some(name) = unknown.into_iter().flatten().next() {
            return Response::error(format!("invalid request: unknown field {name}"));
        }

        if req.load_key_signer.is_some() {
            self.handle_load_key_signer()
        } else if let Some(s) = req.sign_ssh_key {
            self.handle_sign(s.args)
        } else if req.ping.is_some() {
            self.handle_ping()
        } else if req.get_enclave_metrics.is_some() {
            self.handle_metrics()
        } else if let Some(h) = req.hsm {
            let resp = match h.unknown {
                // As above: a command's field one level too high, say.
                Some(name) => HsmResponse::err(ERR_BAD_REQUEST, format!("unknown field {name}")),
                None => self.handle_hsm(h.args),
            };
            Response {
                hsm: Some(resp),
                ..Default::default()
            }
        } else {
            Response::error("unexpected command")
        }
    }

    // ---- signer path ------------------------------------------------------

    /// The P-384 CA key and its stored public key, when the device can sign.
    fn signer(&self) -> Option<(&CaKey, &CaPublicKey)> {
        if !self.state.signer_ready() || self.physical_recovery_authorized {
            return None;
        }
        match (&self.ca, &self.stored_ca) {
            (Some(LiveCa::P384(ca)), Some(StoredCa::P384(pubkey))) => Some((ca, pubkey)),
            _ => None,
        }
    }

    /// Why the signer path refuses: a legacy key, or no unlocked key.
    fn signer_unavailable(&self) -> Response {
        if self.stored_ca == Some(StoredCa::LegacyEd25519) {
            Response::error(LEGACY_KEY_MSG)
        } else {
            Response::error("CA signer is not initialized; call LoadKeySigner first")
        }
    }

    fn handle_ping(&self) -> Response {
        let signer_loaded = self.signer().is_some() && self.clock.is_set();
        Response {
            pong: Some(PingResponse { signer_loaded }),
            ..Default::default()
        }
    }

    fn handle_metrics(&self) -> Response {
        Response {
            enclave_metrics: Some(metrics::build(self.mono.now_micros(), self.heap_free)),
            ..Default::default()
        }
    }

    fn handle_load_key_signer(&self) -> Response {
        if self.signer().is_some() {
            Response {
                load_key_signer: Some(LoadKeySignerResponse {
                    success: true,
                    error: String::new(),
                }),
                ..Default::default()
            }
        } else {
            self.signer_unavailable()
        }
    }

    fn handle_sign(&mut self, req: EnclaveSigningRequest) -> Response {
        if self.signer().is_none() {
            return self.signer_unavailable();
        }
        let now = match self.clock.now_unix(&self.mono) {
            Some(t) => t,
            None => return Response::error("device clock not set; send hsm.setTime first"),
        };
        let v = match validate(&req) {
            Ok(v) => v,
            Err(msg) => return Response::error(msg),
        };
        // Signing needs a *seeded* CSPRNG, not fresh hardware entropy: the
        // ChaCha20 DRBG (seeded at boot/keygen with health-checked TRNG output)
        // produces unique nonces/serials without reseeding. Reseeding per
        // signature would be slow and would make every signature depend on a
        // fresh TRNG health check. Only seed here if boot seeding never
        // succeeded.
        if self.ensure_seeded().is_err() {
            return Response::error("internal error: entropy unavailable");
        }

        let nonce = self.drbg.random_array::<32>();
        let serial = self.drbg.next_u64();
        let valid_after = (now as u64).wrapping_sub(300);
        // Certificate times are whole seconds. Round the requested validity
        // up: truncating turned anything under 1s into a certificate that
        // expired at issuance (validBefore == now), and shortened "1.5s" to
        // 1s. Rounding never crosses the 24h cap, which is a whole second.
        let validity_secs = (v.duration_ns as u64).div_ceil(1_000_000_000);
        let valid_before = (now as u64).wrapping_add(validity_secs);

        let params = CertParams {
            cert_algo: &v.key.cert_algo,
            key_body: &v.key.key_body,
            nonce: &nonce,
            serial,
            key_id: &req.key_id,
            principals: &req.principals,
            valid_after,
            valid_before,
            critical_options: &v.critical_options,
            extensions: &v.extensions,
        };
        // Borrow the fields directly so the DRBG can hedge the signature.
        let (Some(LiveCa::P384(ca)), Some(StoredCa::P384(ca_pub))) = (&self.ca, &self.stored_ca)
        else {
            return self.signer_unavailable();
        };
        let Some(line) = build_certificate(&params, ca, ca_pub, &mut self.drbg) else {
            return Response::error("internal error: certificate signature failed its self-check");
        };
        Response {
            sign_ssh_key: Some(SigningResponse {
                signed_key: line,
                error: String::new(),
            }),
            ..Default::default()
        }
    }

    // ---- management path --------------------------------------------------

    fn handle_hsm(&mut self, h: HsmRequest) -> HsmResponse {
        let n = [
            h.init.is_some(),
            h.generate_key.is_some(),
            h.get_public_key.is_some(),
            h.unlock.is_some(),
            h.lock.is_some(),
            h.set_time.is_some(),
            h.status.is_some(),
            h.change_pin.is_some(),
            h.add_entropy.is_some(),
            h.self_test.is_some(),
            h.factory_reset.is_some(),
            h.reboot_bootloader.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if n != 1 {
            return HsmResponse::err(ERR_BAD_REQUEST, "exactly one hsm command expected");
        }
        if let Some(name) = h.unknown_field() {
            return HsmResponse::err(ERR_BAD_REQUEST, format!("unknown field {name}"));
        }

        if let Some(r) = h.init {
            self.hsm_init(r.args)
        } else if let Some(r) = h.generate_key {
            self.hsm_generate_key(r.args)
        } else if h.get_public_key.is_some() {
            self.hsm_get_public_key()
        } else if let Some(r) = h.unlock {
            self.hsm_unlock(r.args)
        } else if h.lock.is_some() {
            self.hsm_lock()
        } else if let Some(r) = h.set_time {
            self.hsm_set_time(r.args)
        } else if h.status.is_some() {
            self.hsm_status()
        } else if let Some(r) = h.change_pin {
            self.hsm_change_pin(r.args)
        } else if let Some(r) = h.add_entropy {
            self.hsm_add_entropy(r.args)
        } else if h.self_test.is_some() {
            self.hsm_self_test()
        } else if let Some(r) = h.factory_reset {
            self.hsm_factory_reset(r.args)
        } else if let Some(r) = h.reboot_bootloader {
            self.hsm_reboot_bootloader(r.args)
        } else {
            HsmResponse::err(ERR_BAD_REQUEST, "exactly one hsm command expected")
        }
    }

    /// Request a reboot into the USB mass-storage bootloader after the response
    /// is sent. Accepting it forgets every secret in RAM
    /// ([`Self::prepare_for_bootloader`]). The actual reset is
    /// hardware-specific, so the core only sets a flag the firmware consumes via [`Self::take_reboot_requested`]; the
    /// simulator simply ignores it.
    ///
    /// Gated the same way as [`Self::hsm_factory_reset`]: free from
    /// `Uninitialized`/`DevReady` (nothing to protect — a fresh board must be
    /// reboot-able before it's ever initialized, and dev mode has no PIN by
    /// design), but a production device requires proof of PIN knowledge or the
    /// boot-latched physical recovery gesture. A locked-out device accepts
    /// only the physical gesture and never another PIN guess.
    fn hsm_reboot_bootloader(&mut self, req: RebootBootloaderReq) -> HsmResponse {
        match self.state {
            DeviceState::StorageFault => {
                // The mode is unknown, so treat it like a locked-out
                // production device: the physical gesture only, never a PIN.
                if !self.physical_recovery_authorized {
                    return HsmResponse::err(
                        ERR_FLASH,
                        format!(
                            "{}; hold physical recovery low during reset",
                            self.fault_reason()
                        ),
                    );
                }
            }
            DeviceState::ProdLocked | DeviceState::ProdReady => {
                if !self.physical_recovery_authorized {
                    match &req.pin {
                        Some(pin) => {
                            if let Err(resp) = self.verify_pin(pin) {
                                return resp;
                            }
                        }
                        None => {
                            return HsmResponse::err(
                                ERR_BAD_REQUEST,
                                "rebooting into the bootloader requires a PIN or physical recovery held low during reset",
                            )
                        }
                    }
                }
            }
            DeviceState::LockedOut => {
                // Never accept a PIN here — verifying one would reopen a
                // guessing oracle after the retry budget is exhausted.
                if !self.physical_recovery_authorized {
                    return HsmResponse::err(
                        ERR_LOCKED_OUT,
                        "device locked out; hold physical recovery low during reset",
                    );
                }
            }
            DeviceState::Uninitialized | DeviceState::DevReady => {}
        }
        // Before the flag: once it is set, nothing secret is left whatever the
        // firmware does next.
        self.prepare_for_bootloader();
        self.reboot_requested = true;
        HsmResponse::with(|r| r.reboot_bootloader = Some(OkResp { ok: true }))
    }

    fn hsm_init(&mut self, req: InitReq) -> HsmResponse {
        if self.state == DeviceState::StorageFault {
            return self.storage_fault();
        }
        if self.config.is_some() {
            return HsmResponse::err(
                ERR_ALREADY_INIT,
                "device already initialized; factory-reset first",
            );
        }
        match req.mode.as_str() {
            "dev" => {
                let secret = match self.flash.device_secret() {
                    Ok(s) => s,
                    Err(_) => return HsmResponse::err(ERR_INTERNAL, "device secret unavailable"),
                };
                let cfg = DeviceConfig {
                    mode: Mode::Dev,
                    argon2: DEFAULT_ARGON,
                    max_retries: 0,
                    wipe_on_lockout: false,
                    fw_version: fw_version_triple(),
                };
                if !self.adopt_time_floor() {
                    return HsmResponse::err(ERR_FLASH, "failed to migrate the trusted time floor");
                }
                let Some(record_key) = self.record_key.as_ref() else {
                    return HsmResponse::err(ERR_INTERNAL, "device secret unavailable");
                };
                if storage::CONFIG
                    .write(&mut self.flash, record_key, &cfg.to_bytes())
                    .is_err()
                {
                    self.undo_failed_init(false);
                    return HsmResponse::err(ERR_FLASH, "failed to write config");
                }
                self.config = Some(cfg);
                self.state = DeviceState::DevReady;
                self.wrap_kek = Some(dev_kek(&secret));
                HsmResponse::with(|r| {
                    r.init = Some(InitResp {
                        ok: true,
                        mode: "dev".to_string(),
                    })
                })
            }
            "prod" => {
                let pin = match &req.pin {
                    // A copy, because `req` is still borrowed for its other
                    // fields; wiped on drop like the request itself.
                    Some(p) if (PIN_MIN..=PIN_MAX).contains(&p.len()) => Zeroizing::new(p.clone()),
                    Some(_) => {
                        return HsmResponse::err(
                            ERR_BAD_REQUEST,
                            format!("pin must be {PIN_MIN}..{PIN_MAX} bytes"),
                        )
                    }
                    None => return HsmResponse::err(ERR_BAD_REQUEST, "prod mode requires a pin"),
                };
                if self.prepare_keygen_entropy().is_err() {
                    return HsmResponse::err(ERR_ENTROPY, "entropy source unhealthy");
                }
                let salt = self.drbg.random_array::<16>();
                let max_retries = req.max_retries.unwrap_or(10);
                if max_retries == 0 {
                    return HsmResponse::err(
                        ERR_BAD_REQUEST,
                        "maxRetries must be between 1 and 255",
                    );
                }
                let wipe = req.wipe_on_lockout.unwrap_or(false);

                let secret = match self.flash.device_secret() {
                    Ok(s) => s,
                    Err(_) => return HsmResponse::err(ERR_INTERNAL, "device secret unavailable"),
                };
                let Some((ca_secret, ca)) = CaKey::generate(&mut self.drbg) else {
                    return HsmResponse::err(ERR_ENTROPY, "CA key generation failed");
                };
                let pubkey = ca.public_bytes();
                drop(ca); // locked until unlock
                let kek = match pin_kek(pin.as_bytes(), &salt, &DEFAULT_ARGON, &secret) {
                    Ok(k) => k,
                    Err(_) => return HsmResponse::err(ERR_INTERNAL, "key derivation failed"),
                };
                let nonce = self.drbg.random_array::<12>();
                // The DRBG could otherwise replay the scalar it just produced
                // while the device sits locked.
                self.drbg.ratchet();
                let blob = wrap_secret(
                    &kek,
                    KeyAlg::P384,
                    WrapType::PinKek,
                    ca_secret.as_slice(),
                    &pubkey,
                    &salt,
                    &nonce,
                );

                // Write the key first, then config: a config present on boot
                // therefore always implies a key present. The salt rides inside
                // the key blob, so the key record alone is self-unwrapping.
                // Either replace error fails the init: there is no config yet,
                // and the new key has not been disclosed to anyone.
                if !self.adopt_time_floor() {
                    return HsmResponse::err(ERR_FLASH, "failed to migrate the trusted time floor");
                }
                let Some(record_key) = self.record_key.as_ref() else {
                    return HsmResponse::err(ERR_INTERNAL, "device secret unavailable");
                };
                if storage::KEY
                    .replace(&mut self.flash, record_key, &blob.to_bytes())
                    .is_err()
                {
                    self.undo_failed_init(true);
                    return HsmResponse::err(ERR_FLASH, "failed to write key");
                }
                let cfg = DeviceConfig {
                    mode: Mode::Prod,
                    argon2: DEFAULT_ARGON,
                    max_retries,
                    wipe_on_lockout: wipe,
                    fw_version: fw_version_triple(),
                };
                let Some(record_key) = self.record_key.as_ref() else {
                    return HsmResponse::err(ERR_INTERNAL, "device secret unavailable");
                };
                if storage::CONFIG
                    .write(&mut self.flash, record_key, &cfg.to_bytes())
                    .is_err()
                {
                    self.undo_failed_init(true);
                    return HsmResponse::err(ERR_FLASH, "failed to write config");
                }
                self.reset_pin_counter_best_effort();

                self.config = Some(cfg);
                self.stored_ca = Some(StoredCa::P384(pubkey));
                self.ca = None; // locked until unlock
                self.wrap_kek = None;
                self.wrap_salt = None;
                self.pin_backoff_until_ms = 0;
                self.state = DeviceState::ProdLocked;
                HsmResponse::with(|r| {
                    r.init = Some(InitResp {
                        ok: true,
                        mode: "prod".to_string(),
                    })
                })
            }
            _ => HsmResponse::err(ERR_BAD_MODE, "mode must be \"dev\" or \"prod\""),
        }
    }

    fn hsm_generate_key(&mut self, req: GenerateKeyReq) -> HsmResponse {
        match self.state {
            DeviceState::StorageFault => self.storage_fault(),
            DeviceState::DevReady | DeviceState::ProdReady => {
                if self.stored_ca.is_some() && !req.force {
                    return HsmResponse::err(ERR_KEY_EXISTS, "key already exists; pass force=true");
                }
                // Replacing a production CA key destroys the old one, so it
                // takes the same proof as `factoryReset`: an unlocked session
                // alone (whoever reaches the port while the bridge holds it
                // open) is not enough.
                if self.state == DeviceState::ProdReady
                    && self.stored_ca.is_some()
                    && !self.physical_recovery_authorized
                {
                    match &req.pin {
                        Some(pin) => {
                            if let Err(resp) = self.verify_pin(pin) {
                                return resp;
                            }
                        }
                        None => {
                            return HsmResponse::err(
                                ERR_BAD_REQUEST,
                                "replacing the CA key requires a PIN or physical recovery held low during reset",
                            )
                        }
                    }
                }
                let wrap_type = match self.config.map(|c| c.mode) {
                    Some(Mode::Dev) => WrapType::DevKek,
                    Some(Mode::Prod) => WrapType::PinKek,
                    None => return HsmResponse::err(ERR_NOT_INIT, "initialize the device first"),
                };
                let kek = match &self.wrap_kek {
                    Some(k) => Zeroizing::new(**k),
                    None => return HsmResponse::err(ERR_LOCKED, "unlock the device first"),
                };
                // A version 3 key record is refused next to a version 2 config or
                // floor, so those are migrated first. Where no unwrap has
                // vouched for the old key, nothing of version 2 is rewritten.
                if self.guards_hold_legacy() {
                    if self.stored_ca == Some(StoredCa::Unverified)
                        && self.any_legacy(&[storage::CONFIG, storage::TIME_FLOOR])
                    {
                        return HsmResponse::err(ERR_LOCKED, UNVERIFIED_KEY_MSG);
                    }
                    if !self.migrate_guards() {
                        return HsmResponse::err(ERR_FLASH, "the records could not be migrated");
                    }
                }
                if self.prepare_keygen_entropy().is_err() {
                    return HsmResponse::err(ERR_ENTROPY, "entropy source unhealthy");
                }
                // The rotated blob must carry the salt that derived the cached
                // KEK (prod).
                let pin_salt = match (wrap_type, self.wrap_salt) {
                    (WrapType::DevKek, _) => None,
                    (WrapType::PinKek, Some(s)) => Some(s),
                    (WrapType::PinKek, None) => {
                        return HsmResponse::err(ERR_LOCKED, "unlock the device first");
                    }
                };
                let Some((ca_secret, ca)) = CaKey::generate(&mut self.drbg) else {
                    return HsmResponse::err(ERR_ENTROPY, "CA key generation failed");
                };
                let pubkey = ca.public_bytes();
                let nonce = self.drbg.random_array::<12>();
                // The dev KEK takes no salt, so nothing reads a dev blob's salt.
                // Fill it from the DRBG rather than store a constant; draw it
                // last so the secret and nonce draws are unchanged.
                let salt = pin_salt.unwrap_or_else(|| self.drbg.random_array::<16>());
                // The scalar must not stay recomputable from the DRBG state
                // once this session locks.
                self.drbg.ratchet();
                let blob = wrap_secret(
                    &kek,
                    KeyAlg::P384,
                    wrap_type,
                    ca_secret.as_slice(),
                    &pubkey,
                    &salt,
                    &nonce,
                );
                let Some(record_key) = self.record_key.as_ref() else {
                    return HsmResponse::err(ERR_INTERNAL, "device secret unavailable");
                };
                if let Err(e) = storage::KEY.replace(&mut self.flash, record_key, &blob.to_bytes())
                {
                    // The write may have landed all the same.
                    self.load_records();
                    let message = match e {
                        ReplaceError::NotStored => "failed to write key",
                        ReplaceError::OldCopyRemains => {
                            "the new key is in force, but an older copy of the key record may remain"
                        }
                    };
                    return HsmResponse::err(ERR_FLASH, message);
                }
                let line = authorized_line(&pubkey, CA_COMMENT);
                // A recovery boot (dev mode) stores the key but does not load it.
                self.ca = (!self.physical_recovery_authorized).then_some(LiveCa::P384(ca));
                self.stored_ca = Some(StoredCa::P384(pubkey));
                HsmResponse::with(|r| {
                    r.generate_key = Some(GenerateKeyResp {
                        ok: true,
                        public_key: line,
                    })
                })
            }
            DeviceState::ProdLocked | DeviceState::LockedOut => {
                HsmResponse::err(ERR_LOCKED, "unlock the device first")
            }
            DeviceState::Uninitialized => {
                HsmResponse::err(ERR_NOT_INIT, "initialize the device first")
            }
        }
    }

    fn hsm_get_public_key(&self) -> HsmResponse {
        match self.stored_ca {
            Some(StoredCa::P384(pk)) => HsmResponse::with(|r| {
                r.get_public_key = Some(PublicKeyResp {
                    public_key: authorized_line(&pk, CA_COMMENT),
                })
            }),
            Some(StoredCa::LegacyEd25519) => HsmResponse::err(ERR_LEGACY_KEY, LEGACY_KEY_MSG),
            Some(StoredCa::Unverified) => HsmResponse::err(ERR_LOCKED, UNVERIFIED_KEY_MSG),
            None => HsmResponse::err(ERR_NO_KEY, "no CA key present"),
        }
    }

    fn hsm_unlock(&mut self, req: UnlockReq) -> HsmResponse {
        match self.state {
            DeviceState::StorageFault => self.storage_fault(),
            // The PIN is checked even when already unlocked: an `ok` must
            // never mean that a wrong PIN was accepted.
            DeviceState::ProdLocked | DeviceState::ProdReady => {
                // Refused before the PIN is looked at, so no attempt is spent.
                if self.physical_recovery_authorized {
                    return HsmResponse::err(
                        ERR_RECOVERY_BOOT,
                        "physical recovery boot: remove the strap and reset before unlocking",
                    );
                }
                match self.verify_pin(&req.pin) {
                    Ok(unlocked) => {
                        let Some(ca) = live_ca(&unlocked.blob, &unlocked.secret) else {
                            return HsmResponse::err(
                                ERR_INTERNAL,
                                "stored CA key does not match its public key",
                            );
                        };
                        self.ca = Some(ca);
                        self.wrap_kek = Some(unlocked.kek);
                        self.wrap_salt = Some(unlocked.blob.salt);
                        self.state = DeviceState::ProdReady;
                        HsmResponse::with(|r| r.unlock = Some(UnlockResp { ok: true }))
                    }
                    Err(resp) => resp,
                }
            }
            DeviceState::LockedOut => {
                HsmResponse::err(ERR_LOCKED_OUT, "device locked out; factory-reset required")
            }
            DeviceState::DevReady => {
                HsmResponse::err(ERR_BAD_MODE, "device is in dev mode; no unlock required")
            }
            DeviceState::Uninitialized => {
                HsmResponse::err(ERR_NOT_INIT, "initialize the device first")
            }
        }
    }

    fn hsm_lock(&mut self) -> HsmResponse {
        match self.state {
            DeviceState::StorageFault => self.storage_fault(),
            DeviceState::ProdReady => {
                self.drop_live_secrets();
                self.state = DeviceState::ProdLocked;
                HsmResponse::with(|r| r.lock = Some(OkResp { ok: true }))
            }
            DeviceState::ProdLocked | DeviceState::LockedOut => {
                // Defensive cleanup if state and secret presence diverged.
                self.drop_live_secrets();
                HsmResponse::with(|r| r.lock = Some(OkResp { ok: true }))
            }
            DeviceState::DevReady => HsmResponse::err(ERR_BAD_MODE, "dev mode cannot be locked"),
            DeviceState::Uninitialized => {
                HsmResponse::err(ERR_NOT_INIT, "initialize the device first")
            }
        }
    }

    /// Save the uptime measured since the last request into the time floor's
    /// tick log (a no-op until a whole tick is due).
    fn save_time_floor_uptime(&mut self) {
        if let (Some(floor), Some(key)) = (self.time_floor.as_mut(), self.record_key.as_ref()) {
            if floor.save_uptime(&mut self.flash, &self.mono, key).is_err() {
                // A tick that did not reach flash is retried on the next
                // request. Until then the persisted floor only lags real time,
                // the safe direction (see `crate::timefloor`), so the request
                // itself goes ahead.
            }
        }
    }

    fn hsm_set_time(&mut self, req: SetTimeReq) -> HsmResponse {
        if self.trusted_time_floor_unavailable {
            return HsmResponse::err(
                ERR_FLASH,
                "trusted time state is unavailable; reboot or factory-reset after repairing flash",
            );
        }
        let first_set = !self.clock.is_set();
        if !self.physical_recovery_authorized {
            if let Some(floor) = self.time_floor.map(|tf| tf.now(&self.mono)) {
                // No set may put the clock further ahead of the floor than the
                // drift bound: the slack against the floor and the slack
                // against this boot's first value must not add up. Behind the
                // floor, only a boot's first value is measured against it;
                // later ones are held by the clock's own anchor.
                let too_far = match req.unix_seconds.checked_sub(floor) {
                    Some(delta) => {
                        delta > crate::clock::MAX_DRIFT_SECS
                            || (first_set && delta < -crate::clock::MAX_DRIFT_SECS)
                    }
                    None => true,
                };
                if too_far {
                    return HsmResponse::err(
                        ERR_BAD_REQUEST,
                        "unixSeconds drifts too far from persisted trusted time; use physical recovery to re-anchor",
                    );
                }
            }
        }

        // Do not update RAM if persisting a changed trust floor fails.
        let mut next_clock = self.clock;
        match next_clock.set(&self.mono, req.unix_seconds) {
            Ok(previous_set) => {
                // With a floor in place, only the first set of a boot can move
                // it. Later resyncs never do: it advances with measured uptime.
                let new_floor = match self.time_floor {
                    // No floor (first time ever set, or erased by a factory
                    // reset): store one whichever set this is.
                    None => Some((req.unix_seconds, timefloor::MAX_ALLOWANCE_SECS)),
                    _ if !first_set => None,
                    // A deliberate re-anchor under physical recovery: trust
                    // the host's time.
                    Some(_) if self.physical_recovery_authorized => {
                        Some((req.unix_seconds, timefloor::MAX_ALLOWANCE_SECS))
                    }
                    // Otherwise only as far as the drift allowance covers.
                    Some(tf) => tf.absorb(&self.mono, req.unix_seconds),
                };
                if let Some((floor, allowance)) = new_floor {
                    match self.time_floor.as_mut() {
                        // Nothing read from a version 2 floor is written as
                        // version 3 before the migration. A recovery re-anchor
                        // writes the host's time instead.
                        Some(tf) if tf.is_legacy() && !self.physical_recovery_authorized => {
                            tf.hold(&self.mono, floor, allowance)
                        }
                        _ => {
                            let Some(key) = self.record_key.as_ref() else {
                                return HsmResponse::err(ERR_INTERNAL, "device secret unavailable");
                            };
                            match TimeFloor::store(
                                &mut self.flash,
                                &self.mono,
                                key,
                                floor,
                                allowance,
                            ) {
                                Ok(tf) => self.time_floor = Some(tf),
                                Err(_) => {
                                    return HsmResponse::err(
                                        ERR_FLASH,
                                        "failed to persist trusted time floor",
                                    )
                                }
                            }
                        }
                    }
                }
                self.clock = next_clock;
                HsmResponse::with(|r| {
                    r.set_time = Some(SetTimeResp {
                        ok: true,
                        uptime_ms: self.mono.now_micros() / 1000,
                        previous_set,
                    })
                })
            }
            Err(crate::clock::Rejected) => HsmResponse::err(
                ERR_BAD_REQUEST,
                "unixSeconds is implausible or drifts too far from the device's tracked time",
            ),
        }
    }

    fn hsm_status(&mut self) -> HsmResponse {
        let mode = match self.config.map(|c| c.mode) {
            Some(Mode::Dev) => "dev",
            Some(Mode::Prod) => "prod",
            None => "none",
        };
        let retry_remaining = match self.config {
            // Omitted when the counter cannot be read: a full budget would
            // be a guess.
            Some(c) if c.mode == Mode::Prod => pin::count(&mut self.flash)
                .ok()
                .map(|used| (c.max_retries as u32).saturating_sub(used as u32)),
            _ => None,
        };
        let unix_seconds = self.clock.now_unix(&self.mono);
        // In a fault no record is being served at all.
        let legacy_records = self.state != DeviceState::StorageFault
            && self.any_legacy(&[storage::CONFIG, storage::KEY, storage::TIME_FLOOR]);
        let resp = StatusResp {
            state: self.state.as_str().to_string(),
            mode: mode.to_string(),
            key_present: self.stored_ca.is_some(),
            key_type: self
                .stored_ca
                .and_then(StoredCa::key_type)
                .map(ToString::to_string),
            unlocked: self.ca.is_some(),
            clock_set: self.clock.is_set(),
            unix_seconds,
            uptime_ms: self.mono.now_micros() / 1000,
            retry_remaining,
            fw_version: FW_VERSION.to_string(),
            serial: hex_encode(&self.flash.unique_id()),
            heap_free_bytes: self.heap_free,
            otp_secret: self.flash.device_secret().is_ok(),
            glitch_armed: self.glitch_armed,
            secure_boot: self.secure_boot,
            glitch_reset: self.glitch_reset,
            physical_recovery: self.physical_recovery_authorized,
            legacy_records,
        };
        HsmResponse::with(|r| r.status = Some(resp))
    }

    fn hsm_change_pin(&mut self, req: ChangePinReq) -> HsmResponse {
        match self.state {
            DeviceState::StorageFault => return self.storage_fault(),
            DeviceState::ProdReady | DeviceState::ProdLocked => {}
            DeviceState::LockedOut => {
                return HsmResponse::err(
                    ERR_LOCKED_OUT,
                    "device locked out; factory-reset required",
                )
            }
            DeviceState::DevReady => return HsmResponse::err(ERR_BAD_MODE, "dev mode has no PIN"),
            DeviceState::Uninitialized => {
                return HsmResponse::err(ERR_NOT_INIT, "initialize the device first")
            }
        }
        if !(PIN_MIN..=PIN_MAX).contains(&req.new_pin.len()) {
            return HsmResponse::err(
                ERR_BAD_REQUEST,
                format!("new pin must be {PIN_MIN}..{PIN_MAX} bytes"),
            );
        }
        let was_ready = self.state == DeviceState::ProdReady;
        let unlocked = match self.verify_pin(&req.current_pin) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let Some(live) = live_ca(&unlocked.blob, &unlocked.secret) else {
            return HsmResponse::err(ERR_INTERNAL, "stored CA key does not match its public key");
        };
        // The new key record is version 3, so the config and floor must be too.
        if self.guards_hold_legacy() && !self.migrate_guards() {
            return HsmResponse::err(
                ERR_FLASH,
                "the records could not be migrated; the PIN is unchanged",
            );
        }
        // Re-wrap under a fresh salt and the new PIN.
        if self.prepare_keygen_entropy().is_err() {
            return HsmResponse::err(ERR_ENTROPY, "entropy source unhealthy");
        }
        let new_salt = self.drbg.random_array::<16>();
        let cfg = self.config.expect("prod implies config");
        let secret = match self.flash.device_secret() {
            Ok(s) => s,
            Err(_) => return HsmResponse::err(ERR_INTERNAL, "device secret unavailable"),
        };
        let new_kek = match pin_kek(req.new_pin.as_bytes(), &new_salt, &cfg.argon2, &secret) {
            Ok(k) => k,
            Err(_) => return HsmResponse::err(ERR_INTERNAL, "key derivation failed"),
        };
        let nonce = self.drbg.random_array::<12>();
        // The new salt rides inside the key blob, so rotation is a single atomic
        // KEY-record write: there is no separate config write that could tear
        // and strand the secret under a salt the device can no longer
        // reconstruct. The key keeps its algorithm: a legacy Ed25519 key stays
        // one until `generateKey` replaces it.
        let blob = wrap_secret(
            &new_kek,
            unlocked.blob.alg,
            WrapType::PinKek,
            &unlocked.secret,
            &unlocked.blob.pubkey,
            &new_salt,
            &nonce,
        );
        let Some(record_key) = self.record_key.as_ref() else {
            return HsmResponse::err(ERR_INTERNAL, "device secret unavailable");
        };
        if let Err(e) = storage::KEY.replace(&mut self.flash, record_key, &blob.to_bytes()) {
            // The write may have landed all the same, under the new PIN.
            self.load_records();
            let message = match e {
                ReplaceError::NotStored => "failed to write key",
                ReplaceError::OldCopyRemains => {
                    "the new PIN is in force, but an older copy of the key record may remain"
                }
            };
            return HsmResponse::err(ERR_FLASH, message);
        }
        self.reset_pin_counter_best_effort();
        if was_ready {
            self.ca = Some(live);
            self.wrap_kek = Some(new_kek);
            self.wrap_salt = Some(new_salt);
            self.state = DeviceState::ProdReady;
        } else {
            self.ca = None;
            self.wrap_kek = None;
            self.wrap_salt = None;
            self.state = DeviceState::ProdLocked;
        }
        HsmResponse::with(|r| r.change_pin = Some(OkResp { ok: true }))
    }

    fn hsm_add_entropy(&mut self, req: AddEntropyReq) -> HsmResponse {
        let bytes = match hex_decode(&req.hex) {
            Some(b) if b.len() <= MAX_ENTROPY_HEX => b,
            Some(_) => {
                return HsmResponse::err(ERR_BAD_REQUEST, "too much entropy (max 1024 bytes)")
            }
            None => return HsmResponse::err(ERR_BAD_REQUEST, "hex must be valid hexadecimal"),
        };
        self.drbg.mix_host(&bytes);
        HsmResponse::with(|r| r.add_entropy = Some(OkResp { ok: true }))
    }

    fn hsm_self_test(&mut self) -> HsmResponse {
        let p384 = if crate::selftest::p384_kat() {
            "pass"
        } else {
            "fail"
        };
        let sha = if crate::selftest::sha512_kat() {
            "pass"
        } else {
            "fail"
        };
        let aead = if crate::selftest::aead_kat() {
            "pass"
        } else {
            "fail"
        };
        // Health-test the entropy source now (a fresh sample through the RCT
        // and APT gates) rather than reporting a flag set at boot. A reseed
        // that fails leaves the DRBG as it was.
        let drbg_ok = if self.drbg.is_seeded() {
            self.drbg.reseed(&mut self.entropy).is_ok()
        } else {
            self.drbg.seed(&mut self.entropy).is_ok()
        };
        let drbg = if drbg_ok { "pass" } else { "fail" };
        // Every copy of every record checks out against its tag (or, for a
        // legacy one, its CRC) or is erased, the PIN-attempt log decodes, and
        // no repair of the key record is still outstanding.
        let records_ok = [storage::CONFIG, storage::KEY, storage::TIME_FLOOR]
            .iter()
            .all(|pair| match self.record_key.as_ref() {
                Some(key) => pair.copies_intact(&mut self.flash, key) == Ok(true),
                None => pair.both_erased(&mut self.flash) == Ok(true),
            });
        let flash_ok = records_ok
            && pin::count(&mut self.flash).is_ok()
            && (!self.key_heal_failed
                || self
                    .record_key
                    .as_ref()
                    .is_some_and(|key| storage::KEY.is_mirrored(&mut self.flash, key) == Ok(true)));
        let flash = if flash_ok { "pass" } else { "fail" };
        let otp = if self.flash.device_secret().is_ok() {
            "pass"
        } else {
            "fail"
        };
        let ok = [p384, sha, aead, drbg, flash, otp]
            .iter()
            .all(|t| *t == "pass");
        HsmResponse::with(|r| {
            r.self_test = Some(SelfTestResp {
                ok,
                tests: SelfTestDetails {
                    p384_kat: p384.to_string(),
                    sha2_kat: sha.to_string(),
                    aead_kat: aead.to_string(),
                    drbg_health: drbg.to_string(),
                    flash_crc: flash.to_string(),
                    otp_secret: otp.to_string(),
                },
            })
        })
    }

    /// Erase the CA key and all config. A `prodLocked`/`prodReady` device
    /// requires the current PIN (reusing `verify_pin`'s tick/backoff/lockout
    /// accounting — a wrong guess here counts the same as a wrong `unlock`) or
    /// physical recovery sampled by firmware at boot. Locked-out devices only
    /// accept the physical gesture and never verify another PIN.
    fn hsm_factory_reset(&mut self, req: FactoryResetReq) -> HsmResponse {
        if req.confirm != "ERASE" {
            return HsmResponse::err(ERR_BAD_REQUEST, "confirm must be \"ERASE\"");
        }
        match self.state {
            DeviceState::StorageFault => {
                // The mode is unknown, so treat it like a locked-out
                // production device: the physical gesture only, never a PIN.
                if !self.physical_recovery_authorized {
                    return HsmResponse::err(
                        ERR_FLASH,
                        format!(
                            "{}; hold physical recovery low during reset to factory-reset",
                            self.fault_reason()
                        ),
                    );
                }
            }
            DeviceState::ProdLocked | DeviceState::ProdReady => {
                if !self.physical_recovery_authorized {
                    match &req.pin {
                        Some(pin) => {
                            if let Err(resp) = self.verify_pin(pin) {
                                return resp;
                            }
                        }
                        None => {
                            return HsmResponse::err(
                                ERR_BAD_REQUEST,
                                "factory-reset requires a PIN or physical recovery held low during reset",
                            )
                        }
                    }
                }
            }
            DeviceState::LockedOut => {
                if !self.physical_recovery_authorized {
                    return HsmResponse::err(
                        ERR_LOCKED_OUT,
                        "device locked out; hold physical recovery low during reset",
                    );
                }
            }
            DeviceState::Uninitialized | DeviceState::DevReady => {}
        }
        // Drop live secrets from RAM first, regardless of the flash outcome.
        self.drop_live_secrets();

        // Erase every persistent region and verify the records are actually
        // gone; do not claim success while key material may remain.
        // The key goes first, and what guards it (the config with its mode
        // and retry policy, the time floor) only once it is gone: a reset that
        // cannot erase the key must not leave it behind without them.
        let key_gone = self.erase_key_verified();
        let cfg_gone = key_gone && self.erase_record_verified(storage::CONFIG);
        let time_gone = cfg_gone && self.erase_record_verified(storage::TIME_FLOOR);

        // The attempt budget is restored last, and only once nothing it guards
        // is left: a partly failed reset must not hand out fresh guesses.
        if key_gone && cfg_gone && time_gone && pin::reset(&mut self.flash).is_ok() {
            // The floor is gone, so the clock goes too: the next `setTime` is
            // a first set again and stores a new floor.
            self.clock = Clock::new();
            self.stored_ca = None;
            self.config = None;
            self.time_floor = None;
            self.trusted_time_floor_unavailable = false;
            self.pin_backoff_until_ms = 0;
            self.state = DeviceState::Uninitialized;
            return HsmResponse::with(|r| r.factory_reset = Some(OkResp { ok: true }));
        }
        // A region failed to erase. Resync RAM from whatever persists so status
        // reflects reality, then report failure so the operator retries.
        self.load_from_flash();
        HsmResponse::err(
            ERR_FLASH,
            "factory reset incomplete; key material may remain — retry",
        )
    }

    // ---- migration of version 2 records -----------------------------------

    /// Whether any of `pairs` is being served from a version 2 record. One that
    /// cannot be read counts: "none left" is what lets the
    /// `legacy-v2-records` feature be turned off.
    fn any_legacy(&mut self, pairs: &[AbPair]) -> bool {
        let Some(key) = self.record_key.as_ref() else {
            return false;
        };
        pairs.iter().any(|pair| {
            !matches!(
                pair.read_latest(&mut self.flash, key),
                Ok(None | Some(Stored::Authentic(_)))
            )
        })
    }

    /// Whether any copy of the config or the time floor is still a version 2
    /// record. A record a failed write left whole can be in use beside one, so
    /// both copies count, as does one that cannot be read.
    fn guards_hold_legacy(&mut self) -> bool {
        let Some(key) = self.record_key.as_ref() else {
            return false;
        };
        [storage::CONFIG, storage::TIME_FLOOR]
            .iter()
            .any(|pair| pair.holds_legacy(&mut self.flash, key) != Ok(false))
    }

    /// The CA key of a version 2 record has just been unwrapped, so the AEAD
    /// vouches for its public key. Rewrite every record as version 3, the key
    /// last, and wrapped again so that it only opens from a version 3 record.
    /// On a failure the next unwrap or boot tries again; the request that got
    /// here goes on either way.
    fn migrate_records(&mut self, blob: &KeyBlob, secret: &[u8], kek: &[u8; 32]) {
        self.stored_ca = StoredCa::from_blob(blob);
        if !self.migrate_guards() || self.prepare_keygen_entropy().is_err() {
            return;
        }
        let nonce = self.drbg.random_array::<12>();
        let fresh = wrap_secret(
            kek,
            blob.alg,
            blob.wrap_type,
            secret,
            &blob.pubkey,
            &blob.salt,
            &nonce,
        );
        let Some(record_key) = self.record_key.as_ref() else {
            return;
        };
        if storage::KEY
            .replace(&mut self.flash, record_key, &fresh.to_bytes())
            .is_err()
        {
            // Not confirmed. What the pair then reads as says whether the
            // device is still on its version 2 record.
        }
    }

    /// Rewrite the time floor and then the config as version 3 in both copies.
    /// The order matters: a version 3 config or key record makes a version 2
    /// floor refused, and a version 3 key record a version 2 config too, so
    /// this also comes before any new key record. False if either may still be
    /// version 2.
    fn migrate_guards(&mut self) -> bool {
        // An unreadable floor cannot be rewritten.
        if self.trusted_time_floor_unavailable {
            return false;
        }
        let Some(cfg) = self.config else {
            return false;
        };
        let config = cfg.to_bytes();
        if !self.migrate_time_floor() {
            return false;
        }
        let Some(record_key) = self.record_key.as_ref() else {
            return false;
        };
        storage::CONFIG
            .replace(&mut self.flash, record_key, &config)
            .is_ok()
    }

    fn migrate_time_floor(&mut self) -> bool {
        let Some(floor) = self.time_floor else {
            return true;
        };
        let Some(key) = self.record_key.as_ref() else {
            return false;
        };
        let stored = floor.migrate(&mut self.flash, &self.mono, key);
        // Track the new record and the copy that holds it. While flash still
        // reads as version 2, the floor in RAM stays.
        if let Ok(Some(new)) = TimeFloor::load(&mut self.flash, &self.mono, key) {
            if !new.is_legacy() {
                self.time_floor = Some(new);
            }
        }
        stored.is_ok()
    }

    /// Before `init` writes a version 3 key or config: a version 2 floor left
    /// on a blank device is rewritten, or it would be refused from then on.
    fn adopt_time_floor(&mut self) -> bool {
        !self.guards_hold_legacy() || self.migrate_time_floor()
    }

    // ---- helpers ----------------------------------------------------------

    /// Why the device is in `StorageFault`.
    fn fault_reason(&self) -> &'static str {
        if self.flash.device_secret().is_err() {
            "the device secret is unavailable, so the stored records cannot be checked"
        } else {
            "persistent state could not be read at boot"
        }
    }

    /// The refusal for anything that needs persistent state in `StorageFault`.
    fn storage_fault(&self) -> HsmResponse {
        HsmResponse::err(
            ERR_FLASH,
            format!(
                "{}; reboot, or factory-reset under physical recovery",
                self.fault_reason()
            ),
        )
    }

    /// Pre-tick the counter, derive the PIN KEK, and unwrap the seed. On a wrong
    /// PIN, applies backoff and lockout (wiping the key if configured) and
    /// returns the structured error response.
    ///
    /// An attempt is counted only once the device can check it: the key record
    /// and the device secret are read first, so a device that cannot read them
    /// does not use up its owner's budget. Neither read involves the PIN.
    ///
    /// Backoff is enforced as a non-blocking gate before flash writes or
    /// Argon2id work. It has a real failure-relative deadline in RAM and is
    /// conservatively reconstructed from the persisted counter on boot.
    #[allow(clippy::result_large_err)] // HsmResponse is the natural error payload here
    fn verify_pin(&mut self, pin_str: &str) -> Result<Unlocked, HsmResponse> {
        let cfg = self.config.expect("prod implies config");

        let prior_failures = match pin::count(&mut self.flash) {
            Ok(n) => n,
            Err(_) => return Err(HsmResponse::err(ERR_FLASH, "counter read failed")),
        };
        // Callers gate on `LockedOut`, but that state is only as good as the
        // count read at boot. Never derive a KEK once the persisted budget is
        // spent, whatever the in-memory state says.
        if prior_failures >= cfg.max_retries as usize {
            self.enter_locked_out();
            self.wipe_key_after_lockout();
            return Err(pin_error(
                ERR_LOCKED_OUT,
                "too many attempts; device locked out",
                0,
                0,
            ));
        }
        if prior_failures > 0 {
            let now_ms = self.mono.now_micros() / 1000;
            if now_ms < self.pin_backoff_until_ms {
                let remaining = (cfg.max_retries as u32).saturating_sub(prior_failures as u32);
                return Err(pin_error(
                    ERR_BUSY,
                    "still backing off after a recent failed attempt",
                    remaining,
                    (self.pin_backoff_until_ms - now_ms) as u32,
                ));
            }
        }

        // The Argon2 salt that derives the KEK lives in the key blob (v2).
        let Some(record_key) = self.record_key.as_ref() else {
            return Err(HsmResponse::err(ERR_INTERNAL, "device secret unavailable"));
        };
        let record = match storage::KEY.read_latest_fail_closed(&mut self.flash, record_key) {
            Ok(Some(b)) => match b.try_map(|b| KeyBlob::from_bytes(&b)) {
                Some(record) => record,
                None => return Err(HsmResponse::err(ERR_INTERNAL, "corrupt key blob")),
            },
            Ok(None) => return Err(HsmResponse::err(ERR_NO_KEY, "no CA key present")),
            Err(_) => return Err(HsmResponse::err(ERR_FLASH, "key read failed")),
        };
        let secret = match self.flash.device_secret() {
            Ok(s) => s,
            Err(_) => {
                return Err(HsmResponse::err(ERR_INTERNAL, "device secret unavailable"));
            }
        };
        // An attempt is counted only for a PIN the device can go on to check:
        // a heap too short for the key derivation is not the caller's guess.
        if !kdf_can_run(&cfg.argon2) {
            return Err(HsmResponse::err(
                ERR_INTERNAL,
                "not enough memory to check the PIN",
            ));
        }
        // Counted, and confirmed in flash, before the PIN is put to any use.
        let attempts = match pin::tick(&mut self.flash) {
            Ok(a) => a,
            Err(_) => return Err(HsmResponse::err(ERR_FLASH, "counter write failed")),
        };
        let salt = record.content().salt;
        let kek = match pin_kek(pin_str.as_bytes(), &salt, &cfg.argon2, &secret) {
            Ok(k) => k,
            Err(_) => return Err(HsmResponse::err(ERR_INTERNAL, "key derivation failed")),
        };
        match unwrap_stored(&kek, &record) {
            Ok(secret) => {
                self.reset_pin_counter_best_effort();
                if let Stored::Legacy(blob) = &record {
                    self.migrate_records(blob, &secret, &kek);
                }
                let blob = record.into_content();
                Ok(Unlocked { blob, secret, kek })
            }
            Err(_) => {
                let max = cfg.max_retries as u32;
                let backoff = pin::backoff_ms(attempts.saturating_sub(1) as u32);
                self.pin_backoff_until_ms =
                    (self.mono.now_micros() / 1000).saturating_add(backoff as u64);
                if attempts as u32 >= max {
                    self.enter_locked_out();
                    if cfg.wipe_on_lockout {
                        // Only claim the wipe once both key copies are verified
                        // unreadable; otherwise surface a hard error rather than
                        // pretending the CA key was destroyed.
                        if self.erase_key_verified() {
                            self.stored_ca = None;
                        } else {
                            return Err(pin_error(
                                ERR_FLASH,
                                "lockout reached but key wipe failed; key material may remain",
                                0,
                                backoff,
                            ));
                        }
                    }
                    Err(pin_error(
                        ERR_LOCKED_OUT,
                        "too many attempts; device locked out",
                        0,
                        backoff,
                    ))
                } else {
                    let remaining = max.saturating_sub(attempts as u32);
                    Err(pin_error(ERR_BAD_PIN, "incorrect PIN", remaining, backoff))
                }
            }
        }
    }

    /// With `wipeOnLockout`, make sure a locked-out device no longer holds its
    /// key. The wipe normally happens with the last wrong attempt, but that
    /// attempt is counted in flash before the PIN is checked: power lost in
    /// between leaves the budget spent and the key in place, and a wipe that
    /// failed is otherwise never tried again. Nothing is lost by finishing
    /// the job here, since a locked-out device only leaves that state through
    /// a factory reset. Best effort: a failure leaves the key for the next
    /// boot or attempt to retry.
    fn wipe_key_after_lockout(&mut self) {
        let wipe = self
            .config
            .is_some_and(|c| c.mode == Mode::Prod && c.wipe_on_lockout);
        if wipe && self.stored_ca.is_some() && self.erase_key_verified() {
            self.stored_ca = None;
        }
    }

    /// Erase both copies of the CA key record and confirm they read back
    /// erased, retrying once. Returns false if key material may still be
    /// readable in flash, so callers can fail closed instead of claiming the
    /// key was destroyed.
    fn erase_key_verified(&mut self) -> bool {
        self.erase_record_verified(storage::KEY)
    }

    /// [`Self::erase_key_verified`] for any record pair. A record that merely
    /// no longer validates is not erased: its payload is still there.
    fn erase_record_verified(&mut self, pair: AbPair) -> bool {
        for _ in 0..2 {
            for region in [pair.a, pair.b] {
                // The read-back below is the judge, not this status, and one
                // copy's failure must not leave the other untouched.
                self.flash.erase(region).ok();
            }
            if pair.both_erased(&mut self.flash) == Ok(true) {
                return true;
            }
        }
        false
    }

    /// `init` could not write one of its records. Remove what it wrote, so the
    /// device does not come up with a key and no config (or a config the reply
    /// denied), and take the state from what flash then holds.
    fn undo_failed_init(&mut self, wrote_key: bool) {
        // Config first, undoing the write order. A config that landed and
        // cannot be erased keeps its key.
        self.erase_record_verified(storage::CONFIG);
        let no_config = self.record_key.as_ref().is_some_and(|key| {
            matches!(storage::CONFIG.read_latest(&mut self.flash, key), Ok(None))
        });
        if wrote_key && no_config {
            self.erase_key_verified();
        }
        // Whether or not the clean-up worked, this reports what is left.
        self.load_records();
    }

    /// Reset the PIN attempt counter, retrying once on failure (mirrors
    /// [`Self::erase_key_verified`]'s bounded retry). Called after proving PIN
    /// knowledge or committing a fresh config/key — a lingering non-zero
    /// counter here is fail-*closed* (it can only cause a spurious future
    /// lockout, never weaken PIN gating), so this improves reliability
    /// without blocking an otherwise-successful response on a single flash
    /// erase hiccup.
    fn reset_pin_counter_best_effort(&mut self) {
        for _ in 0..2 {
            if pin::reset(&mut self.flash).is_ok() {
                self.pin_backoff_until_ms = 0;
                return;
            }
        }
    }

    /// Drop every production live secret. Safe to call redundantly.
    fn drop_live_secrets(&mut self) {
        self.ca = None;
        self.wrap_kek = None;
        self.wrap_salt = None;
    }

    /// Centralized lockout entry keeps state and secret destruction inseparable.
    fn enter_locked_out(&mut self) {
        self.drop_live_secrets();
        self.state = DeviceState::LockedOut;
    }

    /// Boot could not read or decode persistent state: forget everything
    /// derived from it and serve nothing that depends on it.
    fn enter_storage_fault(&mut self) {
        self.drop_live_secrets();
        self.config = None;
        self.stored_ca = None;
        self.pin_backoff_until_ms = 0;
        self.state = DeviceState::StorageFault;
    }

    /// Force a production device back to `ProdLocked`, dropping the live CA
    /// key, independent of the `hsm.lock` command. Intended for the firmware
    /// to call on a transport-level disconnect (USB bus reset/suspend) —
    /// `docs/THREAT_MODEL.md` documents production devices as re-locking on
    /// exactly those events. Production state and config are checked
    /// independently so a fault cannot suppress cleanup by desynchronizing
    /// them; genuine dev mode retains its normal no-lock behavior. In every
    /// mode it also drops a bootloader reboot that was requested but not yet
    /// carried out.
    pub fn relock_on_transport_reset(&mut self) {
        let production_state = matches!(
            self.state,
            DeviceState::ProdLocked | DeviceState::ProdReady | DeviceState::LockedOut
        );
        let production_config = self.config.map(|c| c.mode) == Some(Mode::Prod);
        // A reboot the previous opener asked for but never saw acknowledged
        // must not fire on the next opener's first request. Accepting it
        // cleared every secret from RAM; with the reboot off, the device goes
        // back to what a boot would give it (a dev device its key, a
        // production one locked) instead of staying half shut down.
        if core::mem::take(&mut self.reboot_requested) {
            self.load_records();
        }
        if production_state || production_config {
            self.drop_live_secrets();
            if self.state == DeviceState::ProdReady {
                self.state = DeviceState::ProdLocked;
            }
        }
    }

    /// Ensure the DRBG has been seeded at least once (used on the signing hot
    /// path, which needs a seeded CSPRNG but not fresh hardware entropy).
    fn ensure_seeded(&mut self) -> Result<(), HalError> {
        if !self.drbg.is_seeded() {
            self.drbg.seed(&mut self.entropy)?;
        }
        Ok(())
    }

    /// Ensure the DRBG is seeded, then reseed from fresh hardware entropy. Used
    /// before generating long-lived CA key material (init / generateKey) for
    /// defense in depth. Both steps health-check (with retry); a persistently
    /// unhealthy source returns [`HalError::Entropy`].
    fn prepare_keygen_entropy(&mut self) -> Result<(), HalError> {
        self.ensure_seeded()?;
        self.drbg.reseed(&mut self.entropy)
    }
}

/// Read the latest record of `pair` and decode it. `Ok(None)` only when both
/// copies are erased; a read error or data that does not decode is an error.
fn read_decoded<F: FlashStore, T>(
    f: &mut F,
    key: &RecordKey,
    pair: AbPair,
    decode: impl FnOnce(&[u8]) -> Option<T>,
) -> Result<Option<Stored<T>>, HalError> {
    match pair.read_latest_fail_closed(f, key)? {
        None => Ok(None),
        Some(record) => record
            .try_map(|bytes| decode(&bytes))
            .map(Some)
            .ok_or(HalError::Flash),
    }
}

/// `s` cut to at most `max` bytes, on a character boundary.
fn cut(mut s: String, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

/// Serialize a reply. Anything longer than [`MAX_RESPONSE_LEN`] is replaced by
/// a fixed error: the host's line buffer is bounded, and an overflow there
/// costs the unlocked session.
fn encode(resp: &Response) -> Vec<u8> {
    let out =
        serde_json::to_vec(resp).unwrap_or_else(|_| br#"{"error":"internal error"}"#.to_vec());
    if out.len() > MAX_RESPONSE_LEN {
        return br#"{"error":"response too large"}"#.to_vec();
    }
    out
}

fn pin_error(code: &str, message: &str, remaining: u32, backoff: u32) -> HsmResponse {
    HsmResponse {
        error: Some(HsmError {
            code: code.to_string(),
            message: message.to_string(),
            remaining_attempts: Some(remaining),
            backoff_ms: Some(backoff),
        }),
        ..Default::default()
    }
}

fn fw_version_triple() -> [u8; 3] {
    let mut parts = FW_VERSION.split('.').map(|p| p.parse::<u8>().unwrap_or(0));
    [
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    ]
}

fn hex_encode(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 0xf) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < b.len() {
        out.push((hexval(b[i])? << 4) | hexval(b[i + 1])?);
        i += 2;
    }
    Some(out)
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[path = "record_auth_tests.rs"]
mod record_auth_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hal::Region;
    use crate::keys::{parse_signature_blob, verify_raw};
    use crate::sshwire::{b64_decode, b64_encode, put_string, Reader};
    use crate::storage::{authentic, authentic_at, mock_key};
    use crate::testhal::{MockClock, MockEntropy, MockFlash};
    use crate::validate::MAX_NAME_LEN;
    use crate::wrap::unwrap_secret;
    use alloc::vec;
    use serde_json::Value;
    use zeroize::Zeroizing;

    fn boot() -> Hsm<MockEntropy, MockClock, MockFlash> {
        Hsm::boot(
            MockEntropy::new(0xC0FFEE),
            MockClock::new(),
            MockFlash::new(),
        )
    }

    fn call<E: EntropySource, F: FlashStore>(hsm: &mut Hsm<E, MockClock, F>, json: &str) -> Value {
        let out = hsm.process_line(json.as_bytes());
        serde_json::from_slice(&out).expect("response is valid JSON")
    }

    /// Advance the mock monotonic clock (test helper for the PIN backoff
    /// gate, which is reset-resistant and therefore keyed off `mono`, not a
    /// blocking sleep — see `verify_pin`).
    fn advance<F: FlashStore>(hsm: &mut Hsm<MockEntropy, MockClock, F>, secs: u64) {
        hsm.mono.advance_secs(secs);
    }

    fn user_ed25519_line() -> String {
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-ed25519");
        put_string(&mut blob, &[0x11u8; 32]);
        format!("ssh-ed25519 {} user@host", b64_encode(&blob))
    }

    fn ca_pub_from_line(line: &str) -> CaPublicKey {
        let mut fields = line.split(' ');
        assert_eq!(fields.next(), Some(keys::KEY_TYPE));
        let raw = b64_decode(fields.next().unwrap()).unwrap();
        let mut r = Reader::new(&raw);
        assert_eq!(r.read_string().unwrap(), keys::KEY_TYPE.as_bytes());
        assert_eq!(r.read_string().unwrap(), b"nistp384");
        let pk = r.read_string().unwrap().try_into().unwrap();
        assert!(r.is_empty());
        pk
    }

    struct CertFields {
        serial: u64,
        cert_type: u32,
        valid_after: u64,
        valid_before: u64,
        principals: Vec<String>,
    }

    /// Walk an ed25519-user certificate, verify the CA signature, and return the
    /// decoded fields.
    fn verify_and_decode(cert_line: &str, ca_pub: &CaPublicKey) -> CertFields {
        let (algo, b64) = cert_line.split_once(' ').unwrap();
        assert_eq!(algo, "ssh-ed25519-cert-v01@openssh.com");
        let raw = b64_decode(b64).unwrap();
        let mut r = Reader::new(&raw);
        assert_eq!(r.read_string().unwrap(), algo.as_bytes()); // cert algo
        r.read_string().unwrap(); // nonce
        r.read_string().unwrap(); // ed25519 user pubkey body
        let serial = read_u64(&raw, &mut r);
        let cert_type = read_u32(&raw, &mut r);
        let _key_id = r.read_string().unwrap();
        let principals_blob = r.read_string().unwrap().to_vec();
        let valid_after = read_u64(&raw, &mut r);
        let valid_before = read_u64(&raw, &mut r);
        r.read_string().unwrap(); // critical options
        r.read_string().unwrap(); // extensions
        r.read_string().unwrap(); // reserved
        assert_eq!(r.read_string().unwrap(), keys::public_blob(ca_pub)); // signature key
        let signed_len = r.position();
        let sig_field = r.read_string().unwrap();
        assert!(r.is_empty(), "no trailing bytes after signature");

        // Verify the CA signature over the bytes-for-signing prefix.
        let sig = parse_signature_blob(sig_field);
        assert!(
            verify_raw(ca_pub, &raw[..signed_len], &sig),
            "CA signature verifies"
        );

        // Decode the principals list.
        let mut pr = Reader::new(&principals_blob);
        let mut principals = Vec::new();
        while !pr.is_empty() {
            principals.push(String::from_utf8(pr.read_string().unwrap().to_vec()).unwrap());
        }

        CertFields {
            serial,
            cert_type,
            valid_after,
            valid_before,
            principals,
        }
    }

    fn read_u64(raw: &[u8], r: &mut Reader<'_>) -> u64 {
        let p = r.position();
        r.skip(8).unwrap();
        u64::from_be_bytes(raw[p..p + 8].try_into().unwrap())
    }
    fn read_u32(raw: &[u8], r: &mut Reader<'_>) -> u32 {
        let p = r.position();
        r.skip(4).unwrap();
        u32::from_be_bytes(raw[p..p + 4].try_into().unwrap())
    }

    /// A signature that does not verify under the recorded CA public key is
    /// never returned (a signing fault could leak the key through it).
    #[test]
    fn sign_withholds_a_signature_that_does_not_verify() {
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        let ok = call(&mut h, &sign_request("1h"));
        assert!(ok["signSshKey"]["signed_key"].is_string(), "{ok}");
        // Stand-in for a fault: the live key no longer matches the record.
        let other = CaKey::from_secret(&[7u8; 48]).unwrap().public_bytes();
        h.stored_ca = Some(StoredCa::P384(other));
        let r = call(&mut h, &sign_request("1h"));
        assert_eq!(
            r["error"],
            "internal error: certificate signature failed its self-check"
        );
        assert!(r.get("signSshKey").is_none(), "{r}");
    }

    #[test]
    fn sub_second_validity_rounds_up_to_a_usable_certificate() {
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        let g = call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        let ca_pub = ca_pub_from_line(g["hsm"]["generateKey"]["publicKey"].as_str().unwrap());
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        for (validity, secs) in [
            ("500ms", 1),
            ("1ns", 1),
            ("1.5s", 2),
            ("1s", 1),
            ("24h", 86400),
        ] {
            let resp = call(&mut h, &sign_request(validity));
            let cert = resp["signSshKey"]["signed_key"]
                .as_str()
                .unwrap_or_else(|| panic!("{validity}: {resp}"));
            let f = verify_and_decode(cert, &ca_pub);
            assert_eq!(f.valid_before, 1_700_000_000 + secs, "{validity}");
        }
    }

    fn sign_request(validity: &str) -> String {
        format!(
            r#"{{"signSshKey":{{"ssh_key":"{}","key_id":"kid","principals":["alice","bob"],"validity":"{}"}}}}"#,
            user_ed25519_line(),
            validity
        )
    }

    /// A subject key whose length prefix is near `u32::MAX` must come back as
    /// a parse error through the same entry point a USB host reaches. On a
    /// 32-bit target (like the device) the reader used to overflow here and
    /// panic; CI runs this suite on i686 to keep that covered.
    #[test]
    fn sign_rejects_huge_key_length_prefix() {
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        for len in [u32::MAX, 0x8000_0000] {
            let mut blob = Vec::new();
            put_string(&mut blob, b"ssh-ed25519");
            blob.extend_from_slice(&len.to_be_bytes());
            blob.extend_from_slice(&[0x11u8; 32]);
            let req = format!(
                r#"{{"signSshKey":{{"ssh_key":"ssh-ed25519 {}","key_id":"kid","principals":["alice"],"validity":"1h"}}}}"#,
                b64_encode(&blob)
            );
            let resp = call(&mut h, &req);
            assert_eq!(
                resp["error"], "failed to parse public key: invalid authorized key",
                "len {len:#x}: {resp}"
            );
        }
        // The device still answers afterwards.
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());
    }

    #[test]
    fn dev_lifecycle_and_signature() {
        let mut h = boot();

        // Uninitialized status.
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "uninitialized");

        // init dev.
        let r = call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        assert_eq!(r["hsm"]["init"]["ok"], true);
        assert_eq!(h.state(), DeviceState::DevReady);

        // generateKey.
        let g = call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        assert_eq!(g["hsm"]["generateKey"]["ok"], true);
        let ca_line = g["hsm"]["generateKey"]["publicKey"]
            .as_str()
            .unwrap()
            .to_string();
        let ca_pub = ca_pub_from_line(&ca_line);

        // Ping before time set: signer not loaded (clock unset).
        let p = call(&mut h, r#"{"ping":{}}"#);
        assert_eq!(p["pong"]["signerLoaded"], false);

        // Sign before time set: fails closed.
        let e = call(&mut h, &sign_request("1h"));
        assert_eq!(e["error"], "device clock not set; send hsm.setTime first");

        // Set time, then ping reports loaded.
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        let p = call(&mut h, r#"{"ping":{}}"#);
        assert_eq!(p["pong"]["signerLoaded"], true);

        // Sign and verify the certificate.
        let resp = call(&mut h, &sign_request("1h"));
        let cert = resp["signSshKey"]["signed_key"].as_str().unwrap();
        let f = verify_and_decode(cert, &ca_pub);
        assert_eq!(f.cert_type, 1); // user cert
        assert_eq!(f.valid_after, 1_700_000_000 - 300);
        assert_eq!(f.valid_before, 1_700_000_000 + 3600);
        assert_eq!(f.principals, vec!["alice".to_string(), "bob".to_string()]);
        assert_ne!(f.serial, 0);
    }

    #[test]
    fn invalid_validity_is_top_level_error() {
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        let e = call(&mut h, &sign_request("25h"));
        assert_eq!(
            e["error"],
            "validity duration 25h0m0s exceeds maximum allowed 24h0m0s"
        );
    }

    #[test]
    fn exactly_one_variant_enforced() {
        let mut h = boot();
        let e = call(&mut h, r#"{"ping":{},"getEnclaveMetrics":{}}"#);
        assert_eq!(
            e["error"],
            "multiple request variants set; expected exactly one"
        );
        let u = call(&mut h, r#"{}"#);
        assert_eq!(u["error"], "unexpected command");
    }

    #[test]
    fn request_must_be_a_json_object() {
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        let g = call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        let ca_line = g["hsm"]["generateKey"]["publicKey"].clone();

        // serde would read an array into `Request` by field position; the
        // fifth element is `hsm`.
        for line in [
            r#"[null,null,null,null,{"factoryReset":{"confirm":"ERASE"}}]"#,
            r#" [null,null,null,null,{"generateKey":{"force":true}}]"#,
            "null",
            r#""ping""#,
            "",
        ] {
            let r = call(&mut h, line);
            assert_eq!(
                r["error"], "json.Unmarshal failed: request must be a JSON object",
                "line {line:?}"
            );
        }
        assert_eq!(h.state(), DeviceState::DevReady);
        let p = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
        assert_eq!(p["hsm"]["getPublicKey"]["publicKey"], ca_line);

        // JSON whitespace before the object is still fine.
        let s = call(&mut h, " \t\r\n{\"hsm\":{\"status\":{}}}");
        assert_eq!(s["hsm"]["status"]["state"], "devReady");
    }

    /// The same positional fill one level down: each variant and command is
    /// an object, never an array.
    #[test]
    fn nested_commands_must_be_json_objects() {
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        let g = call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        let ca_line = g["hsm"]["generateKey"]["publicKey"].clone();

        for line in [
            r#"{"hsm":{"factoryReset":["ERASE"]}}"#,
            r#"{"hsm":{"generateKey":[true]}}"#,
            r#"{"hsm":[null,{"force":true}]}"#,
            r#"{"hsm":{"status":[]}}"#,
            r#"{"signSshKey":["ssh-ed25519 AAAA","id",["root"],"1h"]}"#,
            r#"{"ping":[]}"#,
        ] {
            let r = call(&mut h, line);
            let err = r["error"].as_str().unwrap_or_default();
            assert!(
                err.starts_with("json.Unmarshal failed: invalid type: sequence"),
                "line {line}: {r}"
            );
        }
        assert_eq!(h.state(), DeviceState::DevReady);
        let p = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
        assert_eq!(p["hsm"]["getPublicKey"]["publicKey"], ca_line);

        // `null` still means absent, as before.
        let s = call(&mut h, r#"{"ping":null,"hsm":{"lock":null,"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "devReady", "{s}");
    }

    #[test]
    fn prod_lifecycle_unlock_lock() {
        let mut h = boot();
        let r = call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2","maxRetries":3}}}"#,
        );
        assert_eq!(r["hsm"]["init"]["mode"], "prod");
        assert_eq!(h.state(), DeviceState::ProdLocked);

        // getPublicKey works while locked.
        let pk = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
        let ca_line = pk["hsm"]["getPublicKey"]["publicKey"]
            .as_str()
            .unwrap()
            .to_string();
        let ca_pub = ca_pub_from_line(&ca_line);

        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);

        // Sign while locked: fails.
        let e = call(&mut h, &sign_request("1h"));
        assert_eq!(
            e["error"],
            "CA signer is not initialized; call LoadKeySigner first"
        );

        // Wrong PIN: bad-pin error with remaining attempts.
        let w = call(&mut h, r#"{"hsm":{"unlock":{"pin":"wrongpin"}}}"#);
        assert_eq!(w["hsm"]["error"]["code"], "ERR_BAD_PIN");
        assert_eq!(w["hsm"]["error"]["remainingAttempts"], 2);
        assert_eq!(h.state(), DeviceState::ProdLocked);

        // The next attempt is gated until the reported backoff elapses (see
        // `verify_pin`); advance past it before retrying.
        advance(&mut h, 1);

        // Correct PIN: unlocked.
        let u = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#);
        assert_eq!(u["hsm"]["unlock"]["ok"], true);
        assert_eq!(h.state(), DeviceState::ProdReady);

        // Sign works, signature verifies against the same CA pubkey.
        let resp = call(&mut h, &sign_request("2h"));
        let cert = resp["signSshKey"]["signed_key"].as_str().unwrap();
        let f = verify_and_decode(cert, &ca_pub);
        // +1 for the `advance(&mut h, 1)` paid out above to clear the backoff gate.
        assert_eq!(f.valid_before, 1_700_000_000 + 1 + 7200);

        // Lock: signing fails again.
        call(&mut h, r#"{"hsm":{"lock":{}}}"#);
        assert_eq!(h.state(), DeviceState::ProdLocked);
        let e = call(&mut h, &sign_request("1h"));
        assert_eq!(
            e["error"],
            "CA signer is not initialized; call LoadKeySigner first"
        );
    }

    /// If the attempt counter does not advance (a write-protected or failing
    /// sector accepts the program and changes nothing), unlock must stop
    /// before the KEK is derived. Otherwise every guess, right or wrong, would
    /// be free.
    #[test]
    fn unlock_refuses_when_attempt_tick_does_not_stick() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2","maxRetries":3}}}"#,
        );
        h.flash.set_silent_program_drop(Some(Region::PinCounter));
        for pin in ["wrongpin", "hunter2"] {
            let r = call(
                &mut h,
                &format!(r#"{{"hsm":{{"unlock":{{"pin":"{pin}"}}}}}}"#),
            );
            assert_eq!(r["hsm"]["error"]["code"], "ERR_FLASH", "{pin}: {r}");
            assert_eq!(h.state(), DeviceState::ProdLocked);
            assert_eq!(pin::count(&mut h.flash).unwrap(), 0);
        }

        h.flash.set_silent_program_drop(None);
        let u = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#);
        assert_eq!(u["hsm"]["unlock"]["ok"], true, "{u}");
    }

    #[test]
    fn prod_lockout_and_factory_reset() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2","maxRetries":3,"wipeOnLockout":true}}}"#,
        );
        // Three wrong attempts -> lockout, key wiped. Each attempt is gated
        // behind the previous one's backoff (see `verify_pin`).
        for _ in 0..3 {
            call(&mut h, r#"{"hsm":{"unlock":{"pin":"nope"}}}"#);
            advance(&mut h, 1);
        }
        assert_eq!(h.state(), DeviceState::LockedOut);
        let e = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#);
        assert_eq!(e["hsm"]["error"]["code"], "ERR_LOCKED_OUT");
        // getPublicKey now fails: key was wiped.
        let pk = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
        assert_eq!(pk["hsm"]["error"]["code"], "ERR_NO_KEY");

        // LockedOut devices never accept another PIN. Recovery requires the
        // boot-latched physical gesture.
        let denied = call(&mut h, r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#);
        assert_eq!(denied["hsm"]["error"]["code"], "ERR_LOCKED_OUT");
        h.set_physical_recovery_authorized(true);
        let fr = call(&mut h, r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#);
        assert_eq!(fr["hsm"]["factoryReset"]["ok"], true);
        assert_eq!(h.state(), DeviceState::Uninitialized);
    }

    /// After wipe-on-lockout the key is gone but the budget is still spent;
    /// a reboot used to bring the device back as prodLocked.
    #[test]
    fn wiped_lockout_is_still_locked_out_after_reboot() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2","maxRetries":3,"wipeOnLockout":true}}}"#,
            );
            for _ in 0..3 {
                call(&mut h, r#"{"hsm":{"unlock":{"pin":"nope"}}}"#);
                advance(&mut h, 1);
            }
            assert_eq!(h.state(), DeviceState::LockedOut);
        }
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "lockedOut", "{s}");
        assert_eq!(s["hsm"]["status"]["keyPresent"], false);
        let fr = call(
            &mut h,
            r#"{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"hunter2"}}}"#,
        );
        assert_eq!(fr["hsm"]["error"]["code"], "ERR_LOCKED_OUT", "{fr}");
    }

    #[test]
    fn factory_reset_requires_pin_or_physical_recovery_when_locked() {
        // A prodLocked device must not be destroyable by an attacker who only
        // has USB/physical access but not the PIN — the primary regression
        // test for the unauthenticated-factoryReset finding.
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );
        assert_eq!(h.state(), DeviceState::ProdLocked);

        // No PIN and no physical recovery: rejected, key intact.
        let denied = call(&mut h, r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#);
        assert_eq!(denied["hsm"]["error"]["code"], "ERR_BAD_REQUEST");
        assert_eq!(h.state(), DeviceState::ProdLocked);

        // Wrong pin: rejected as a normal bad-PIN attempt (ticks the counter).
        let wrong = call(
            &mut h,
            r#"{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"nope"}}}"#,
        );
        assert_eq!(wrong["hsm"]["error"]["code"], "ERR_BAD_PIN");
        assert_eq!(h.state(), DeviceState::ProdLocked);
        advance(&mut h, 1);

        // Correct pin: erases as before.
        let ok = call(
            &mut h,
            r#"{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"hunter2pw"}}}"#,
        );
        assert_eq!(ok["hsm"]["factoryReset"]["ok"], true);
        assert_eq!(h.state(), DeviceState::Uninitialized);
    }

    #[test]
    fn factory_reset_physical_recovery_bypasses_forgotten_pin() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );
        // A legacy wire-level force field is ignored and grants no authority.
        let legacy = call(
            &mut h,
            r#"{"hsm":{"factoryReset":{"confirm":"ERASE","force":true}}}"#,
        );
        assert_eq!(legacy["hsm"]["error"]["code"], "ERR_BAD_REQUEST");
        h.set_physical_recovery_authorized(true);
        let r = call(&mut h, r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#);
        assert_eq!(r["hsm"]["factoryReset"]["ok"], true);
        assert_eq!(h.state(), DeviceState::Uninitialized);
    }

    #[test]
    fn reboot_bootloader_requires_pin_or_physical_recovery_when_locked() {
        // Mirrors the factoryReset gating: a locked device must not let an
        // unauthenticated USB party force it into the bootloader, which (pre
        // secure-boot burn) accepts arbitrary firmware over the same USB link.
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );

        let denied = call(&mut h, r#"{"hsm":{"rebootBootloader":{}}}"#);
        assert_eq!(denied["hsm"]["error"]["code"], "ERR_BAD_REQUEST");

        let legacy = call(&mut h, r#"{"hsm":{"rebootBootloader":{"force":true}}}"#);
        assert_eq!(legacy["hsm"]["error"]["code"], "ERR_BAD_REQUEST");

        h.set_physical_recovery_authorized(true);
        let recovered = call(&mut h, r#"{"hsm":{"rebootBootloader":{}}}"#);
        assert_eq!(recovered["hsm"]["rebootBootloader"]["ok"], true);
    }

    #[test]
    fn replacing_a_prod_key_requires_pin_or_physical_recovery() {
        // An unlocked session must not be enough to destroy the CA key: the
        // bridge holds the port open, so anyone who reaches the management
        // socket would otherwise be able to rotate it away.
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );
        call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        let original = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#)["hsm"]["getPublicKey"]
            ["publicKey"]
            .clone();
        assert!(original.is_string(), "{original}");

        let denied = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        assert_eq!(
            denied["hsm"]["error"]["code"], "ERR_BAD_REQUEST",
            "{denied}"
        );
        let wrong = call(
            &mut h,
            r#"{"hsm":{"generateKey":{"force":true,"pin":"wrongpin"}}}"#,
        );
        assert_eq!(wrong["hsm"]["error"]["code"], "ERR_BAD_PIN", "{wrong}");
        let kept = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
        assert_eq!(kept["hsm"]["getPublicKey"]["publicKey"], original);

        // A recovery boot never unlocks, so the strap alone cannot reach the
        // replacement either: it takes a factory reset.
        h.set_physical_recovery_authorized(true);
        let refused = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        assert_eq!(refused["hsm"]["error"]["code"], "ERR_LOCKED", "{refused}");
        let kept = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
        assert_eq!(kept["hsm"]["getPublicKey"]["publicKey"], original);
    }

    #[test]
    fn replacing_a_prod_key_with_the_pin_keeps_the_session_unlocked() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );
        call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        let original = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#)["hsm"]["getPublicKey"]
            ["publicKey"]
            .clone();

        let rotated = call(
            &mut h,
            r#"{"hsm":{"generateKey":{"force":true,"pin":"hunter2pw"}}}"#,
        );
        assert_eq!(rotated["hsm"]["generateKey"]["ok"], true, "{rotated}");
        assert_ne!(rotated["hsm"]["generateKey"]["publicKey"], original);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "prodReady");
        // The new key is wrapped under the same PIN.
        call(&mut h, r#"{"hsm":{"lock":{}}}"#);
        let u = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        assert_eq!(u["hsm"]["unlock"]["ok"], true, "{u}");
    }

    #[test]
    fn transport_reset_drops_a_pending_bootloader_reboot() {
        // The firmware consumes the flag only after the ack is written. If
        // that write fails, the session ends with the flag still set, and the
        // next opener must not inherit a reboot it never authorized.
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );
        let r = call(
            &mut h,
            r#"{"hsm":{"rebootBootloader":{"pin":"hunter2pw"}}}"#,
        );
        assert_eq!(r["hsm"]["rebootBootloader"]["ok"], true, "{r}");
        h.relock_on_transport_reset();
        call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert!(!h.take_reboot_requested());
    }

    #[test]
    fn lockout_reached_by_a_power_cut_still_wipes_the_key() {
        // The last attempt is counted in flash before the PIN is checked. If
        // power is lost during the KDF, the next boot finds the budget spent
        // and must finish what wipeOnLockout promised.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            let r = call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":2,"wipeOnLockout":true}}}"#,
            );
            assert_eq!(r["hsm"]["init"]["ok"], true, "{r}");
            let wrong = call(&mut h, r#"{"hsm":{"unlock":{"pin":"wrongpin"}}}"#);
            assert_eq!(wrong["hsm"]["error"]["code"], "ERR_BAD_PIN", "{wrong}");
        }
        // The second attempt got as far as its tick, then the power went.
        assert_eq!(pin::tick(&mut flash).unwrap(), 2);
        assert!(storage::KEY
            .read_latest(&mut flash, &mock_key())
            .map(authentic)
            .unwrap()
            .is_some());

        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "lockedOut", "{s}");
        assert_eq!(s["hsm"]["status"]["keyPresent"], false, "{s}");
        drop(h);
        assert!(storage::KEY
            .read_latest(&mut flash, &mock_key())
            .map(authentic)
            .unwrap()
            .is_none());
    }

    #[test]
    fn lockout_without_wipe_keeps_the_key_across_reboot() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":1}}}"#,
            );
        }
        assert_eq!(pin::tick(&mut flash).unwrap(), 1);
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "lockedOut", "{s}");
        assert_eq!(s["hsm"]["status"]["keyPresent"], true, "{s}");
    }

    #[test]
    fn locked_out_recovery_never_verifies_pin_but_allows_physical_reboot() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":1}}}"#,
        );
        assert_eq!(
            call(&mut h, r#"{"hsm":{"unlock":{"pin":"wrongpin"}}}"#)["hsm"]["error"]["code"],
            "ERR_LOCKED_OUT"
        );
        let pin = call(
            &mut h,
            r#"{"hsm":{"rebootBootloader":{"pin":"hunter2pw"}}}"#,
        );
        assert_eq!(pin["hsm"]["error"]["code"], "ERR_LOCKED_OUT");
        h.set_physical_recovery_authorized(true);
        let recovered = call(&mut h, r#"{"hsm":{"rebootBootloader":{}}}"#);
        assert_eq!(recovered["hsm"]["rebootBootloader"]["ok"], true);
    }

    #[test]
    fn reboot_bootloader_unrestricted_before_provisioning() {
        // A fresh, never-initialized board must stay reboot-able into the
        // bootloader with no PIN — there is nothing to protect yet, and it
        // must be flashable for the very first time.
        let mut h = boot();
        assert_eq!(h.state(), DeviceState::Uninitialized);
        let r = call(&mut h, r#"{"hsm":{"rebootBootloader":{}}}"#);
        assert_eq!(r["hsm"]["rebootBootloader"]["ok"], true);
    }

    #[test]
    fn pin_backoff_gate_resists_reboot() {
        // The core regression test for the reset-skippable-backoff finding: a
        // failed attempt's backoff must still be paid out even across a real
        // reboot (a fresh `Hsm`/monotonic clock over the same persisted
        // flash), not just within one continuous session.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":10}}}"#,
            );
            let w = call(&mut h, r#"{"hsm":{"unlock":{"pin":"nope"}}}"#);
            assert_eq!(w["hsm"]["error"]["code"], "ERR_BAD_PIN");
        }
        // "Reboot": fresh Hsm, fresh monotonic clock (starts at 0 again), same
        // flash — the persisted attempt count survives, so the gate must
        // still refuse an immediate retry even with the correct PIN.
        let mut h2 = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let too_soon = call(&mut h2, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        assert_eq!(too_soon["hsm"]["error"]["code"], "ERR_BUSY");
        assert_eq!(h2.state(), DeviceState::ProdLocked);

        // Waiting out the reported backoff (from this boot's zero point) lets
        // the correct PIN through.
        advance(&mut h2, 1);
        let ok = call(&mut h2, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        assert_eq!(ok["hsm"]["unlock"]["ok"], true);
    }

    #[test]
    fn pin_backoff_is_relative_to_the_failure_not_total_uptime() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":10}}}"#,
        );
        advance(&mut h, 60);
        let wrong = call(&mut h, r#"{"hsm":{"unlock":{"pin":"wrongpin"}}}"#);
        assert_eq!(wrong["hsm"]["error"]["code"], "ERR_BAD_PIN");
        let immediate = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        assert_eq!(immediate["hsm"]["error"]["code"], "ERR_BUSY");
    }

    #[test]
    fn prod_init_rejects_zero_retry_budget() {
        let mut h = boot();
        let r = call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":0}}}"#,
        );
        assert_eq!(r["hsm"]["error"]["code"], "ERR_BAD_REQUEST");
        assert_eq!(h.state(), DeviceState::Uninitialized);
    }

    #[test]
    fn lockout_drops_live_secrets_and_cannot_sign() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":1}}}"#,
        );
        call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());

        let locked = call(
            &mut h,
            r#"{"hsm":{"changePin":{"currentPin":"wrongpin","newPin":"newpassword"}}}"#,
        );
        assert_eq!(locked["hsm"]["error"]["code"], "ERR_LOCKED_OUT");
        assert_eq!(h.state(), DeviceState::LockedOut);
        assert!(h.ca.is_none());
        assert!(h.wrap_kek.is_none());
        assert!(h.wrap_salt.is_none());
        assert!(call(&mut h, &sign_request("1h"))["error"].is_string());
    }

    #[test]
    fn transport_reset_scrubs_prod_ready_secrets_when_config_is_missing() {
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );
        call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        assert_eq!(h.state(), DeviceState::ProdReady);
        assert!(h.ca.is_some());
        assert!(h.wrap_kek.is_some());
        assert!(h.wrap_salt.is_some());

        // Model a fault that desynchronizes cached config from production
        // state. Transport cleanup must rely on the state independently.
        h.config = None;
        h.relock_on_transport_reset();
        assert_eq!(h.state(), DeviceState::ProdLocked);
        assert!(h.ca.is_none());
        assert!(h.wrap_kek.is_none());
        assert!(h.wrap_salt.is_none());
    }

    #[test]
    fn pin_backoff_gate_does_not_apply_to_first_attempt() {
        // No prior failures means no gate — a freshly initialized device's
        // very first unlock must not be delayed.
        let mut h = boot();
        call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
        );
        let ok = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2pw"}}}"#);
        assert_eq!(ok["hsm"]["unlock"]["ok"], true);
    }

    #[test]
    fn set_time_rejects_implausible_first_value() {
        let mut h = boot();
        let r = call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_BAD_REQUEST");
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["clockSet"], false);
    }

    #[test]
    fn set_time_rejects_large_forward_jump_after_first_set() {
        // The regression test for the unbounded-setTime finding: a
        // signing-capable host must not be able to march the clock a year
        // into the future immediately before signing, to pre-mint
        // certificates dated outside their true issuance window.
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        let ok = call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        assert_eq!(ok["hsm"]["setTime"]["ok"], true);

        let one_year = 365 * 24 * 3600;
        let jumped = call(
            &mut h,
            &format!(
                r#"{{"hsm":{{"setTime":{{"unixSeconds":{}}}}}}}"#,
                1_700_000_000 + one_year
            ),
        );
        assert_eq!(jumped["hsm"]["error"]["code"], "ERR_BAD_REQUEST");

        // The clock did not move: a cert signed now still gets the original
        // (unjumped) validity window.
        let resp = call(&mut h, &sign_request("1h"));
        let cert = resp["signSshKey"]["signed_key"].as_str().unwrap();
        let ca_line = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#)["hsm"]["getPublicKey"]
            ["publicKey"]
            .as_str()
            .unwrap()
            .to_string();
        let ca_pub = ca_pub_from_line(&ca_line);
        let f = verify_and_decode(cert, &ca_pub);
        assert_eq!(f.valid_before, 1_700_000_000 + 3600);
    }

    #[test]
    fn persisted_time_floor_blocks_reboot_reanchor_without_physical_recovery() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            assert_eq!(
                call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#)["hsm"]["setTime"]
                    ["ok"],
                true
            );
        }
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let one_year = 365 * 24 * 3600;
        let denied = call(
            &mut h,
            &format!(
                r#"{{"hsm":{{"setTime":{{"unixSeconds":{}}}}}}}"#,
                1_700_000_000 + one_year
            ),
        );
        assert_eq!(denied["hsm"]["error"]["code"], "ERR_BAD_REQUEST");
        h.set_physical_recovery_authorized(true);
        let recovered = call(
            &mut h,
            &format!(
                r#"{{"hsm":{{"setTime":{{"unixSeconds":{}}}}}}}"#,
                1_700_000_000 + one_year
            ),
        );
        assert_eq!(recovered["hsm"]["setTime"]["ok"], true);
    }

    fn set_time_line(unix: i64) -> String {
        format!(r#"{{"hsm":{{"setTime":{{"unixSeconds":{unix}}}}}}}"#)
    }

    /// The floor used to be saved only hourly, so after 50 minutes of uptime
    /// a replug with a minute of downtime came back more than 15 minutes
    /// "ahead" of it and the honest host was refused until physical recovery.
    #[test]
    fn honest_replug_after_long_uptime_is_accepted() {
        let t0 = 1_700_000_000i64;
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            assert_eq!(
                call(&mut h, &set_time_line(t0))["hsm"]["setTime"]["ok"],
                true
            );
            // The bridge resyncs every 5 minutes.
            for i in 1..=10 {
                advance(&mut h, 300);
                let r = call(&mut h, &set_time_line(t0 + 300 * i));
                assert_eq!(r["hsm"]["setTime"]["ok"], true, "{r}");
            }
        }
        // Unplugged for a minute, then the bridge sets the real time.
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let r = call(&mut h, &set_time_line(t0 + 3000 + 60));
        assert_eq!(r["hsm"]["setTime"]["ok"], true, "{r}");
    }

    /// A host that claims the furthest-ahead time the device accepts on every
    /// boot used to gain 15 minutes per reboot, because the floor saved later
    /// in that boot was derived from the host's time. Now only the drift
    /// allowance can move the floor past measured uptime.
    #[test]
    fn reboot_cycles_cannot_ratchet_the_floor() {
        let t0 = 1_700_000_000i64;
        let mut real = t0;
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            assert_eq!(
                call(&mut h, &set_time_line(t0))["hsm"]["setTime"]["ok"],
                true
            );
        }
        for cycle in 0..24u64 {
            let mut h = Hsm::boot(MockEntropy::new(cycle), MockClock::new(), &mut flash);
            let floor = h.time_floor.unwrap().now(&h.mono);
            let claimed = floor + crate::clock::MAX_DRIFT_SECS;
            let r = call(&mut h, &set_time_line(claimed));
            assert_eq!(r["hsm"]["setTime"]["ok"], true, "cycle {cycle}: {r}");
            // An hour of uptime with the usual 5-minute traffic.
            for _ in 0..12 {
                advance(&mut h, 300);
                real += 300;
                call(&mut h, r#"{"ping":{}}"#);
            }
        }
        let h = Hsm::boot(MockEntropy::new(99), MockClock::new(), &mut flash);
        let ahead = h.time_floor.unwrap().now(&h.mono) - real;
        // The full allowance granted at the anchor plus one day's refill.
        let bound = 2 * timefloor::MAX_ALLOWANCE_SECS as i64;
        assert!(ahead <= bound, "floor ran {ahead}s ahead of real time");
        assert!(ahead > 0, "the hostile host should have used its allowance");
    }

    /// A long power-off is more than the allowance can absorb: the first set
    /// is refused and physical recovery re-anchors.
    #[test]
    fn long_downtime_needs_physical_recovery() {
        let t0 = 1_700_000_000i64;
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            assert_eq!(
                call(&mut h, &set_time_line(t0))["hsm"]["setTime"]["ok"],
                true
            );
        }
        let later = t0 + 2 * 3600;
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let r = call(&mut h, &set_time_line(later));
        assert_eq!(r["hsm"]["error"]["code"], "ERR_BAD_REQUEST", "{r}");
        drop(h);
        let mut h = Hsm::boot(MockEntropy::new(3), MockClock::new(), &mut flash);
        h.set_physical_recovery_authorized(true);
        assert_eq!(
            call(&mut h, &set_time_line(later))["hsm"]["setTime"]["ok"],
            true
        );
        drop(h);
        // The re-anchor is persisted: the next boot accepts the new time.
        let mut h = Hsm::boot(MockEntropy::new(4), MockClock::new(), &mut flash);
        assert_eq!(
            call(&mut h, &set_time_line(later + 30))["hsm"]["setTime"]["ok"],
            true
        );
    }

    #[test]
    fn trusted_time_floor_read_error_fails_closed() {
        for region in [crate::hal::Region::TimeA, crate::hal::Region::TimeB] {
            let mut flash = MockFlash::new();
            storage::TIME_FLOOR
                .write(&mut flash, &mock_key(), &1_700_000_000i64.to_be_bytes())
                .unwrap();
            flash.set_read_fault(Some(region));

            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            // Physical recovery authorizes a deliberate large re-anchor, but
            // never bypasses unavailable trusted-time storage.
            h.set_physical_recovery_authorized(true);
            let r = call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1731536000}}}"#);
            assert_eq!(r["hsm"]["error"]["code"], "ERR_FLASH");
            assert!(!h.clock.is_set());

            // The boot's failure remains latched even if the transient fault
            // clears. A clean reboot re-reads the persisted floor safely.
            h.flash.set_read_fault(None);
            let retry = call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
            assert_eq!(retry["hsm"]["error"]["code"], "ERR_FLASH");
            drop(h);

            let mut rebooted = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
            let recovered = call(
                &mut rebooted,
                r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#,
            );
            assert_eq!(recovered["hsm"]["setTime"]["ok"], true);
        }
    }

    #[test]
    fn malformed_trusted_time_floor_fails_closed() {
        let mut flash = MockFlash::new();
        storage::TIME_FLOOR
            .write(&mut flash, &mock_key(), b"short")
            .unwrap();

        let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
        let r = call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_FLASH");
        assert!(!h.clock.is_set());
    }

    fn init_prod_three_retries(flash: &mut MockFlash) {
        let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), flash);
        let r = call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2","maxRetries":3}}}"#,
        );
        assert_eq!(r["hsm"]["init"]["mode"], "prod", "{r}");
    }

    /// A config record that cannot be read at boot used to look like an
    /// uninitialized device, which accepts `init` from anyone on USB.
    #[test]
    fn unreadable_config_at_boot_is_a_storage_fault() {
        for region in [Region::ConfigA, Region::ConfigB] {
            let mut flash = MockFlash::new();
            init_prod_three_retries(&mut flash);
            flash.set_read_fault(Some(region));
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
            assert_eq!(h.state(), DeviceState::StorageFault);
            let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
            assert_eq!(s["hsm"]["status"]["state"], "storageFault");
            for req in [
                r#"{"hsm":{"init":{"mode":"dev"}}}"#,
                r#"{"hsm":{"generateKey":{}}}"#,
                r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#,
                r#"{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"hunter2"}}}"#,
            ] {
                let r = call(&mut h, req);
                assert_eq!(r["hsm"]["error"]["code"], "ERR_FLASH", "{req}: {r}");
            }
            // The key survived all of that; a clean boot finds it again.
            h.flash.set_read_fault(None);
            drop(h);
            let h = Hsm::boot(MockEntropy::new(3), MockClock::new(), &mut flash);
            assert_eq!(h.state(), DeviceState::ProdLocked);
            assert!(h.stored_ca.is_some());
        }
    }

    #[test]
    fn corrupt_config_or_key_record_is_a_storage_fault() {
        for region in [Region::ConfigA, Region::KeyA] {
            let mut flash = MockFlash::new();
            init_prod_three_retries(&mut flash);
            // Both copies hold data that is not a valid record.
            let other = if region == Region::ConfigA {
                Region::ConfigB
            } else {
                Region::KeyB
            };
            flash.corrupt(region, 20, 0x00);
            flash.corrupt(other, 0, 0x00);
            let h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
            assert_eq!(h.state(), DeviceState::StorageFault, "{region:?}");
        }
    }

    /// Physical recovery clears a storage fault with a factory reset.
    #[test]
    fn storage_fault_factory_resets_under_physical_recovery() {
        let mut flash = MockFlash::new();
        init_prod_three_retries(&mut flash);
        flash.corrupt(Region::ConfigA, 20, 0x00);
        flash.corrupt(Region::ConfigB, 0, 0x00);
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        assert_eq!(h.state(), DeviceState::StorageFault);
        h.set_physical_recovery_authorized(true);
        let r = call(&mut h, r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#);
        assert_eq!(r["hsm"]["factoryReset"]["ok"], true, "{r}");
        assert_eq!(h.state(), DeviceState::Uninitialized);
    }

    /// An unreadable PIN counter used to count as zero attempts, so a
    /// locked-out device came back as prodLocked.
    #[test]
    fn unreadable_pin_counter_does_not_hide_a_lockout() {
        let mut flash = MockFlash::new();
        init_prod_three_retries(&mut flash);
        {
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
            for _ in 0..3 {
                advance(&mut h, 60);
                call(&mut h, r#"{"hsm":{"unlock":{"pin":"wrongpin"}}}"#);
            }
            assert_eq!(h.state(), DeviceState::LockedOut);
        }
        flash.set_read_fault(Some(Region::PinCounter));
        let h = Hsm::boot(MockEntropy::new(3), MockClock::new(), &mut flash);
        assert_eq!(h.state(), DeviceState::StorageFault);
        drop(h);
        flash.set_read_fault(None);
        let h = Hsm::boot(MockEntropy::new(4), MockClock::new(), &mut flash);
        assert_eq!(h.state(), DeviceState::LockedOut);
    }

    /// The PIN check itself refuses once the persisted count is at the limit,
    /// even if the in-memory state says the device is only locked.
    #[test]
    fn spent_retry_budget_refuses_even_the_right_pin() {
        let mut flash = MockFlash::new();
        init_prod_three_retries(&mut flash);
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        assert_eq!(h.state(), DeviceState::ProdLocked);
        for _ in 0..3 {
            pin::tick(&mut h.flash).unwrap();
        }
        advance(&mut h, 60);
        let r = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_LOCKED_OUT", "{r}");
        assert_eq!(h.state(), DeviceState::LockedOut);
        assert_eq!(pin::count(&mut h.flash).unwrap(), 3);
    }

    #[test]
    fn factory_reset_erases_persisted_time_floor() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
            call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
            assert_eq!(
                call(&mut h, r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#)["hsm"]
                    ["factoryReset"]["ok"],
                true
            );
        }
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let one_year = 365 * 24 * 3600;
        let resync = call(
            &mut h,
            &format!(
                r#"{{"hsm":{{"setTime":{{"unixSeconds":{}}}}}}}"#,
                1_700_000_000 + one_year
            ),
        );
        assert_eq!(resync["hsm"]["setTime"]["ok"], true);
    }

    #[test]
    fn persistence_across_reboot() {
        // Build a flash image with dev mode + key, then "reboot" into a new Hsm
        // over the same flash and confirm the key reloads.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
            call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
            assert!(h.state() == DeviceState::DevReady);
        }
        // Reboot.
        let mut h2 = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        assert_eq!(h2.state(), DeviceState::DevReady);
        let s = call(&mut h2, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["keyPresent"], true);
        assert_eq!(s["hsm"]["status"]["unlocked"], true); // dev key auto-loads
    }

    #[test]
    fn dev_wrap_fills_unused_salt_from_drbg() {
        // The dev KEK takes no salt, so a dev blob's salt is filler. It must
        // come from the DRBG, not a constant, and must not stop the key from
        // loading after a reboot.
        fn stored_salt(flash: &mut MockFlash) -> [u8; 16] {
            let bytes = storage::KEY
                .read_latest(flash, &mock_key())
                .map(authentic)
                .unwrap()
                .expect("key record");
            KeyBlob::from_bytes(&bytes).expect("valid key blob").salt
        }
        let mut flash = MockFlash::new();
        let pubkey = {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
            call(&mut h, r#"{"hsm":{"generateKey":{}}}"#)["hsm"]["generateKey"]["publicKey"].clone()
        };
        let first = stored_salt(&mut flash);
        assert_ne!(first, [0u8; 16]);
        {
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
            let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
            assert_eq!(s["hsm"]["status"]["unlocked"], true);
            let p = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
            assert_eq!(p["hsm"]["getPublicKey"]["publicKey"], pubkey);
            call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        }
        assert_ne!(stored_salt(&mut flash), first);
    }

    #[test]
    fn prod_persists_locked_across_reboot() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2"}}}"#,
            );
        }
        let h2 = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        assert_eq!(h2.state(), DeviceState::ProdLocked);
    }

    #[test]
    fn self_test_passes() {
        let mut h = boot();
        let r = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
        assert_eq!(r["hsm"]["selfTest"]["ok"], true);
        for t in [
            "p384Kat",
            "sha2Kat",
            "aeadKat",
            "drbgHealth",
            "flashCrc",
            "otpSecret",
        ] {
            assert_eq!(r["hsm"]["selfTest"]["tests"][t], "pass", "{t}");
        }
    }

    /// Entropy that can be switched to a stuck output after boot.
    struct SwitchableEntropy {
        inner: MockEntropy,
        stuck: bool,
    }

    impl EntropySource for SwitchableEntropy {
        fn fill_raw(&mut self, buf: &mut [u8]) -> Result<(), HalError> {
            if self.stuck {
                buf.fill(0x55);
                Ok(())
            } else {
                self.inner.fill_raw(buf)
            }
        }
    }

    /// `ok` used to leave out drbgHealth, which itself only reported a flag
    /// set at boot.
    #[test]
    fn self_test_fails_when_the_entropy_source_goes_stuck() {
        let entropy = SwitchableEntropy {
            inner: MockEntropy::new(1),
            stuck: false,
        };
        let mut h = Hsm::boot(entropy, MockClock::new(), MockFlash::new());
        let r = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
        assert_eq!(r["hsm"]["selfTest"]["ok"], true, "{r}");
        h.entropy.stuck = true;
        let r = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
        assert_eq!(r["hsm"]["selfTest"]["tests"]["drbgHealth"], "fail");
        assert_eq!(r["hsm"]["selfTest"]["ok"], false);
    }

    /// flashCrc used to pass whenever reading the config did not error,
    /// even with a copy failing its CRC.
    #[test]
    fn self_test_reports_a_corrupt_record_copy() {
        let mut h = boot();
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        let r = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
        assert_eq!(r["hsm"]["selfTest"]["tests"]["flashCrc"], "pass", "{r}");
        // Damage one key copy; the device still loads from the other.
        let (region, _) = storage::KEY
            .read_latest_fail_closed_located(&mut h.flash, &mock_key())
            .map(authentic_at)
            .unwrap()
            .unwrap();
        h.flash.corrupt(region, 20, 0x00);
        let r = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
        assert_eq!(r["hsm"]["selfTest"]["tests"]["flashCrc"], "fail");
        assert_eq!(r["hsm"]["selfTest"]["ok"], false);
    }

    #[test]
    fn missing_device_secret_fails_closed() {
        // A device whose OTP secret is unprovisioned/unreadable must refuse
        // every KEK operation (init in either mode) with ERR_INTERNAL, while
        // status stays reachable.
        let mut h = Hsm::boot(
            MockEntropy::new(1),
            MockClock::new(),
            MockFlash::without_device_secret(),
        );
        let r = call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_INTERNAL");
        let r = call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2"}}}"#,
        );
        assert_eq!(r["hsm"]["error"]["code"], "ERR_INTERNAL");
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "uninitialized");
    }

    #[test]
    fn dev_key_does_not_load_without_device_secret() {
        // Provision normally, then "move" the flash image to a device whose
        // OTP secret is gone: the key must not load and signing must refuse.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
            call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        }
        let snapshot = flash.snapshot();
        let mut moved = MockFlash::without_device_secret();
        assert!(moved.restore(&snapshot));
        let mut h2 = Hsm::boot(MockEntropy::new(2), MockClock::new(), moved);
        let s = call(&mut h2, r#"{"hsm":{"status":{}}}"#);
        // The records cannot be checked either, so nothing is taken from them.
        assert_eq!(s["hsm"]["status"]["state"], "storageFault");
        assert_eq!(s["hsm"]["status"]["keyPresent"], false);
        assert_eq!(s["hsm"]["status"]["unlocked"], false); // KEK never derived
    }

    #[test]
    fn wrong_device_secret_does_not_unwrap_dev_key() {
        // Same flash image, different chip (different OTP secret): the AEAD
        // tag must fail and the key must not load.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
            call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        }
        let snapshot = flash.snapshot();
        let mut other_chip = MockFlash::with_device_secret([0xEE; 32]);
        assert!(other_chip.restore(&snapshot));
        let mut h2 = Hsm::boot(MockEntropy::new(2), MockClock::new(), other_chip);
        let s = call(&mut h2, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["unlocked"], false);
    }

    #[test]
    fn change_pin_writes_only_the_key_record_and_rotates_salt() {
        // Regression: the Argon2 salt lives in the key blob, so PIN rotation is
        // a single atomic KEY-record write — it must not touch the config
        // record, and the new PIN must unwrap the seed after a reboot while the
        // old PIN must not. (A split key/config write could otherwise strand
        // the CA key on a torn write.)
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"oldpassword"}}}"#,
            );
        }
        let cfg_before = storage::CONFIG
            .read_latest(&mut flash, &mock_key())
            .map(authentic)
            .unwrap();
        {
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
            assert_eq!(
                call(&mut h, r#"{"hsm":{"unlock":{"pin":"oldpassword"}}}"#)["hsm"]["unlock"]["ok"],
                true
            );
            assert_eq!(
                call(
                    &mut h,
                    r#"{"hsm":{"changePin":{"currentPin":"oldpassword","newPin":"newpassword"}}}"#
                )["hsm"]["changePin"]["ok"],
                true
            );
        }
        let cfg_after = storage::CONFIG
            .read_latest(&mut flash, &mock_key())
            .map(authentic)
            .unwrap();
        assert_eq!(
            cfg_before, cfg_after,
            "change_pin must not rewrite the config record"
        );
        // Old PIN rejected, new PIN unlocks — the rotated salt persisted with the key.
        {
            let mut h = Hsm::boot(MockEntropy::new(3), MockClock::new(), &mut flash);
            assert_eq!(h.state(), DeviceState::ProdLocked);
            let bad = call(&mut h, r#"{"hsm":{"unlock":{"pin":"oldpassword"}}}"#);
            assert_eq!(bad["hsm"]["error"]["code"], "ERR_BAD_PIN");
        }
        {
            let mut h = Hsm::boot(MockEntropy::new(4), MockClock::new(), &mut flash);
            // The previous block's rejected old-PIN attempt persisted a
            // failure to flash; a fresh boot's monotonic clock restarts at
            // zero, so the backoff gate must be waited out again here too
            // (this is precisely the reset-resistance `verify_pin` provides).
            advance(&mut h, 1);
            assert_eq!(
                call(&mut h, r#"{"hsm":{"unlock":{"pin":"newpassword"}}}"#)["hsm"]["unlock"]["ok"],
                true
            );
        }
    }

    #[test]
    fn factory_reset_fails_closed_when_erase_fails() {
        // A failed erase must not be reported as a successful reset.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"}}}"#,
            );
        }
        flash.set_erase_fault(true);
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        h.set_physical_recovery_authorized(true);
        let r = call(&mut h, r#"{"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_FLASH");
        // State must reflect reality: the key record is still present.
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["keyPresent"], true);
        assert_eq!(s["hsm"]["status"]["state"], "prodLocked");
    }

    #[test]
    fn lockout_wipe_fails_closed_when_erase_fails() {
        // wipe-on-lockout must verify the erase; if the key cannot be destroyed,
        // surface ERR_FLASH rather than claiming the key was wiped.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","maxRetries":1,"wipeOnLockout":true}}}"#,
            );
        }
        flash.set_erase_fault(true);
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        // First wrong attempt reaches maxRetries=1 → lockout → wipe → erase fails.
        let r = call(&mut h, r#"{"hsm":{"unlock":{"pin":"wrongpwxx"}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_FLASH");
        // The key must still be reported present (the wipe did not happen).
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["keyPresent"], true);
        assert_eq!(s["hsm"]["status"]["state"], "lockedOut");
    }

    /// Replace the key record with an Ed25519 one of the kind earlier firmware
    /// wrote, under the same KEK and salt the device would use.
    fn plant_legacy_ed25519(flash: &mut MockFlash, pin: Option<&str>) -> [u8; 32] {
        let legacy_pub = [0x5Eu8; 32];
        let otp = flash.device_secret().unwrap();
        let (kek, wrap_type, salt) = match pin {
            Some(pin) => {
                let current = storage::KEY
                    .read_latest(flash, &mock_key())
                    .map(authentic)
                    .unwrap()
                    .unwrap();
                let salt = KeyBlob::from_bytes(&current).unwrap().salt;
                let kek = pin_kek(pin.as_bytes(), &salt, &DEFAULT_ARGON, &otp).unwrap();
                (kek, WrapType::PinKek, salt)
            }
            None => (dev_kek(&otp), WrapType::DevKek, [0u8; 16]),
        };
        let blob = wrap_secret(
            &kek,
            KeyAlg::Ed25519,
            wrap_type,
            &[0x42; 32],
            &legacy_pub,
            &salt,
            &[3; 12],
        );
        assert_eq!(blob.to_bytes().len(), 109, "the Ed25519 record size");
        storage::KEY
            .write(flash, &mock_key(), &blob.to_bytes())
            .unwrap();
        legacy_pub
    }

    fn stored_blob(flash: &mut MockFlash) -> KeyBlob {
        KeyBlob::from_bytes(
            &storage::KEY
                .read_latest(flash, &mock_key())
                .map(authentic)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }

    /// The signer path refuses a legacy key with the rotation hint, whatever
    /// its lock state.
    fn assert_signer_refuses_legacy<F: FlashStore>(h: &mut Hsm<MockEntropy, MockClock, F>) {
        let ping = call(h, r#"{"ping":{}}"#);
        assert_eq!(ping["pong"]["signerLoaded"], false, "{ping}");
        assert_eq!(call(h, r#"{"loadKeySigner":{}}"#)["error"], LEGACY_KEY_MSG);
        let sign = call(h, &sign_request("1h"));
        assert_eq!(sign["error"], LEGACY_KEY_MSG, "{sign}");
        assert!(sign.get("signSshKey").is_none());
        let pk = call(h, r#"{"hsm":{"getPublicKey":{}}}"#);
        assert_eq!(pk["hsm"]["error"]["code"], "ERR_LEGACY_KEY", "{pk}");
    }

    /// A production device upgraded from Ed25519 firmware keeps its key
    /// record and PIN, refuses to sign with the old key, and moves to P-384
    /// with `generateKey` (force) after unlocking.
    #[test]
    fn legacy_ed25519_prod_key_unlocks_refuses_and_rotates() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            let r = call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2"}}}"#,
            );
            assert_eq!(r["hsm"]["init"]["ok"], true, "{r}");
        }
        let legacy_pub = plant_legacy_ed25519(&mut flash, Some("hunter2"));

        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "prodLocked");
        assert_eq!(s["hsm"]["status"]["keyPresent"], true);
        assert_eq!(s["hsm"]["status"]["keyType"], "ssh-ed25519");
        assert_signer_refuses_legacy(&mut h);
        let early = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        assert_eq!(early["hsm"]["error"]["code"], "ERR_LOCKED", "{early}");

        // The old PIN still unlocks, and unlocking does not make it sign.
        let u = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#);
        assert_eq!(u["hsm"]["unlock"]["ok"], true, "{u}");
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["unlocked"], true);
        assert_signer_refuses_legacy(&mut h);

        // A PIN change keeps the key as it is: still Ed25519, same public key.
        let c = call(
            &mut h,
            r#"{"hsm":{"changePin":{"currentPin":"hunter2","newPin":"correct horse"}}}"#,
        );
        assert_eq!(c["hsm"]["changePin"]["ok"], true, "{c}");
        assert_signer_refuses_legacy(&mut h);

        // Rotation needs force, like any key replacement.
        let r = call(&mut h, r#"{"hsm":{"generateKey":{}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_KEY_EXISTS", "{r}");
        // ...and, in production, the PIN again.
        let r = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        assert_eq!(r["hsm"]["error"]["code"], "ERR_BAD_REQUEST", "{r}");
        let r = call(
            &mut h,
            r#"{"hsm":{"generateKey":{"force":true,"pin":"correct horse"}}}"#,
        );
        let ca_line = r["hsm"]["generateKey"]["publicKey"]
            .as_str()
            .unwrap()
            .to_string();
        let ca_pub = ca_pub_from_line(&ca_line);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["keyType"], "ecdsa-sha2-nistp384");
        let pk = call(&mut h, r#"{"hsm":{"getPublicKey":{}}}"#);
        assert_eq!(pk["hsm"]["getPublicKey"]["publicKey"], ca_line);
        let signed = call(&mut h, &sign_request("1h"));
        verify_and_decode(
            signed["signSshKey"]["signed_key"].as_str().unwrap(),
            &ca_pub,
        );
        drop(h);

        // The rotated record is P-384 under the changed PIN.
        let blob = stored_blob(&mut flash);
        assert_eq!(blob.alg, KeyAlg::P384);
        assert_ne!(blob.pubkey.as_slice(), legacy_pub.as_slice());
        let mut h = Hsm::boot(MockEntropy::new(3), MockClock::new(), &mut flash);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        let old = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#);
        assert_eq!(old["hsm"]["error"]["code"], "ERR_BAD_PIN", "{old}");
        advance(&mut h, 60);
        let u = call(&mut h, r#"{"hsm":{"unlock":{"pin":"correct horse"}}}"#);
        assert_eq!(u["hsm"]["unlock"]["ok"], true, "{u}");
        let signed = call(&mut h, &sign_request("1h"));
        verify_and_decode(
            signed["signSshKey"]["signed_key"].as_str().unwrap(),
            &ca_pub,
        );
    }

    /// The PIN change on a legacy key rewrites the record with the same
    /// algorithm and public key, so nothing about the key changes but its
    /// wrap.
    #[test]
    fn legacy_ed25519_change_pin_keeps_the_key() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2"}}}"#,
            );
        }
        let legacy_pub = plant_legacy_ed25519(&mut flash, Some("hunter2"));
        {
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
            let c = call(
                &mut h,
                r#"{"hsm":{"changePin":{"currentPin":"hunter2","newPin":"654321"}}}"#,
            );
            assert_eq!(c["hsm"]["changePin"]["ok"], true, "{c}");
            assert_eq!(h.state(), DeviceState::ProdLocked);
        }
        let blob = stored_blob(&mut flash);
        assert_eq!(blob.alg, KeyAlg::Ed25519);
        assert_eq!(blob.pubkey.as_slice(), legacy_pub.as_slice());
        let otp = flash.device_secret().unwrap();
        let kek = pin_kek(b"654321", &blob.salt, &DEFAULT_ARGON, &otp).unwrap();
        assert_eq!(*unwrap_secret(&kek, &blob).unwrap(), [0x42; 32]);
    }

    /// A dev-mode device with a legacy key reports it, refuses to sign, and
    /// rotates without a PIN.
    #[test]
    fn legacy_ed25519_dev_key_refuses_and_rotates() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        }
        plant_legacy_ed25519(&mut flash, None);
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "devReady");
        assert_eq!(s["hsm"]["status"]["keyType"], "ssh-ed25519");
        assert_eq!(s["hsm"]["status"]["unlocked"], true);
        assert_signer_refuses_legacy(&mut h);
        let r = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        let ca_pub = ca_pub_from_line(r["hsm"]["generateKey"]["publicKey"].as_str().unwrap());
        let signed = call(&mut h, &sign_request("1h"));
        verify_and_decode(
            signed["signSshKey"]["signed_key"].as_str().unwrap(),
            &ca_pub,
        );
    }

    /// A key record whose secret does not produce its stored public key is
    /// never loaded: the device refuses to unlock rather than sign with a key
    /// other than the one it advertises.
    #[test]
    fn unlock_refuses_a_record_whose_public_key_does_not_match() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2"}}}"#,
            );
        }
        let mut blob = stored_blob(&mut flash);
        let otp = flash.device_secret().unwrap();
        let kek = pin_kek(b"hunter2", &blob.salt, &DEFAULT_ARGON, &otp).unwrap();
        let secret = unwrap_secret(&kek, &blob).unwrap();
        blob.pubkey = CaKey::from_secret(&[7u8; 48])
            .unwrap()
            .public_bytes()
            .to_vec();
        let forged = wrap_secret(
            &kek,
            KeyAlg::P384,
            WrapType::PinKek,
            &secret,
            &blob.pubkey,
            &blob.salt,
            &[9; 12],
        );
        storage::KEY
            .write(&mut flash, &mock_key(), &forged.to_bytes())
            .unwrap();
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let u = call(&mut h, r#"{"hsm":{"unlock":{"pin":"hunter2"}}}"#);
        assert_eq!(u["hsm"]["error"]["code"], "ERR_INTERNAL", "{u}");
        assert_eq!(h.state(), DeviceState::ProdLocked);
    }

    const STATUS: &str = r#"{"hsm":{"status":{}}}"#;

    #[test]
    fn new_keys_are_p384_records() {
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
            let line = call(&mut h, r#"{"hsm":{"generateKey":{}}}"#)["hsm"]["generateKey"]
                ["publicKey"]
                .as_str()
                .unwrap()
                .to_string();
            assert!(line.starts_with("ecdsa-sha2-nistp384 "), "{line}");
            assert!(line.ends_with(" picosignet-ca"), "{line}");
            let s = call(&mut h, STATUS);
            assert_eq!(s["hsm"]["status"]["keyType"], "ecdsa-sha2-nistp384");
        }
        let kb = stored_blob(&mut flash);
        assert_eq!((kb.alg, kb.wrap_type), (KeyAlg::P384, WrapType::DevKek));
        assert_eq!(kb.to_bytes()[0], 5);

        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(
                &mut h,
                r#"{"hsm":{"init":{"mode":"prod","pin":"password1"}}}"#,
            );
        }
        let kb = stored_blob(&mut flash);
        assert_eq!((kb.alg, kb.wrap_type), (KeyAlg::P384, WrapType::PinKek));
        assert_eq!(kb.to_bytes()[0], 6);
    }

    #[test]
    fn status_omits_key_type_without_a_key() {
        let mut h = boot();
        let s = call(&mut h, STATUS);
        assert!(s["hsm"]["status"].get("keyType").is_none(), "{s}");
        call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        let s = call(&mut h, STATUS);
        assert!(s["hsm"]["status"].get("keyType").is_none(), "{s}");
    }

    #[test]
    fn a_p384_record_whose_secret_does_not_match_its_public_key_never_loads() {
        // Only a firmware bug could write one (the AEAD authenticates the
        // record), but the key must not be used if it happens.
        let mut flash = MockFlash::new();
        {
            let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), &mut flash);
            call(&mut h, r#"{"hsm":{"init":{"mode":"dev"}}}"#);
        }
        let secret = flash.device_secret().unwrap();
        let wrong_pub = CaKey::from_secret(&[8; 48]).unwrap().public_bytes();
        let blob = wrap_secret(
            &dev_kek(&secret),
            KeyAlg::P384,
            WrapType::DevKek,
            &[7; 48],
            &wrong_pub,
            &[0; 16],
            &[0; 12],
        );
        storage::KEY
            .write(&mut flash, &mock_key(), &blob.to_bytes())
            .unwrap();
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let s = call(&mut h, STATUS);
        assert_eq!(s["hsm"]["status"]["keyPresent"], true);
        assert_eq!(s["hsm"]["status"]["unlocked"], false);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        assert!(call(&mut h, &sign_request("1h"))
            .get("signSshKey")
            .is_none());
    }

    // ---- shared fixtures for the tests below --------------------------------

    type MockHsm = Hsm<MockEntropy, MockClock, MockFlash>;

    const NOW: i64 = 1_700_000_000;
    const PIN: &str = "hunter2pw";
    const BAD: &str = "wrongpin";
    const NEW_PIN: &str = "replacement-pin";
    const NO_SIGNER: &str = "CA signer is not initialized; call LoadKeySigner first";

    fn hsm_line(command: &str, body: &str) -> String {
        format!(r#"{{"hsm":{{"{command}":{body}}}}}"#)
    }

    /// The five commands that take a PIN.
    const PIN_COMMANDS: [&str; 5] = [
        "unlock",
        "changePin",
        "factoryReset",
        "rebootBootloader",
        "generateKey",
    ];

    fn pin_line(command: &str, pin: &str) -> String {
        let body = match command {
            "unlock" | "rebootBootloader" => format!(r#"{{"pin":"{pin}"}}"#),
            "changePin" => format!(r#"{{"currentPin":"{pin}","newPin":"{NEW_PIN}"}}"#),
            "factoryReset" => format!(r#"{{"confirm":"ERASE","pin":"{pin}"}}"#),
            "generateKey" => format!(r#"{{"force":true,"pin":"{pin}"}}"#),
            other => panic!("{other} takes no PIN"),
        };
        hsm_line(command, &body)
    }

    /// A freshly provisioned production device, left in prodLocked.
    fn prod_device(max_retries: u8, wipe: bool) -> MockHsm {
        let mut h = boot();
        let r = call(
            &mut h,
            &hsm_line(
                "init",
                &format!(
                    r#"{{"mode":"prod","pin":"{PIN}","maxRetries":{max_retries},"wipeOnLockout":{wipe}}}"#
                ),
            ),
        );
        assert_eq!(r["hsm"]["init"]["ok"], true, "{r}");
        h
    }

    fn unlock(h: &mut MockHsm) {
        let r = call(h, &pin_line("unlock", PIN));
        assert_eq!(r["hsm"]["unlock"]["ok"], true, "{r}");
    }

    fn set_clock(h: &mut MockHsm) {
        let r = call(h, &set_time_line(NOW));
        assert_eq!(r["hsm"]["setTime"]["ok"], true, "{r}");
    }

    fn succeeded(r: &Value) -> bool {
        r.get("error").is_none() && r["hsm"].get("error").is_none()
    }

    fn error_code(r: &Value) -> &str {
        r["hsm"]["error"]["code"].as_str().unwrap_or("")
    }

    fn attempts(h: &mut MockHsm) -> usize {
        pin::count(&mut h.flash).unwrap()
    }

    /// status without the field that moves on its own.
    fn status_of(h: &mut MockHsm) -> Value {
        let mut s = call(h, STATUS)["hsm"]["status"].clone();
        s.as_object_mut().expect("status object").remove("uptimeMs");
        s
    }

    fn public_key_of(h: &mut MockHsm) -> Value {
        call(h, r#"{"hsm":{"getPublicKey":{}}}"#)
    }

    fn assert_no_live_secrets(h: &MockHsm, context: &str) {
        assert!(h.ca.is_none(), "{context}: live CA key");
        assert!(h.wrap_kek.is_none(), "{context}: wrapping key");
        assert!(h.wrap_salt.is_none(), "{context}: wrapping salt");
    }

    // ---- authorization matrix -----------------------------------------------

    macro_rules! listed_enum {
        ($name:ident { $($variant:ident),* $(,)? }) => {
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            enum $name { $($variant),* }
            impl $name {
                const ALL: &'static [$name] = &[$($name::$variant),*];
            }
        };
    }

    // Every state a session can be in. The order is the column order of the
    // matrix.
    listed_enum!(St {
        Uninit,
        DevNoKey,
        DevKey,
        ProdLocked,
        ProdReady,
        LockedOut,
        LockedOutWiped,
        Fault,
    });

    listed_enum!(Cmd {
        LoadKeySigner,
        Sign,
        Ping,
        Metrics,
        InitDev,
        InitProd,
        GenerateKey,
        ForceNoPin,
        ForceBadPin,
        ForceGoodPin,
        GetPublicKey,
        UnlockGood,
        UnlockBad,
        Lock,
        SetTime,
        Status,
        ChangePinGood,
        ChangePinBad,
        AddEntropy,
        SelfTest,
        ResetBadConfirm,
        ResetNoPin,
        ResetBadPin,
        ResetGoodPin,
        RebootNoPin,
        RebootBadPin,
        RebootGoodPin,
    });

    /// A new request variant or hsm command must not compile until someone
    /// has looked at this and given it a row in the matrix.
    #[allow(dead_code)]
    fn every_wire_command_has_a_matrix_row(request: Request, command: HsmRequest) {
        let Request {
            load_key_signer: _,
            sign_ssh_key: _,
            ping: _,
            get_enclave_metrics: _,
            hsm: _,
        } = request;
        let HsmRequest {
            init: _,
            generate_key: _,
            get_public_key: _,
            unlock: _,
            lock: _,
            set_time: _,
            status: _,
            change_pin: _,
            add_entropy: _,
            self_test: _,
            factory_reset: _,
            reboot_bootloader: _,
        } = command;
    }

    impl Cmd {
        fn line(self) -> String {
            let init_prod = format!(r#"{{"mode":"prod","pin":"{PIN}"}}"#);
            match self {
                Cmd::LoadKeySigner => r#"{"loadKeySigner":{}}"#.into(),
                Cmd::Sign => sign_request("1h"),
                Cmd::Ping => r#"{"ping":{}}"#.into(),
                Cmd::Metrics => r#"{"getEnclaveMetrics":{}}"#.into(),
                Cmd::InitDev => hsm_line("init", r#"{"mode":"dev"}"#),
                Cmd::InitProd => hsm_line("init", &init_prod),
                Cmd::GenerateKey => hsm_line("generateKey", "{}"),
                Cmd::ForceNoPin => hsm_line("generateKey", r#"{"force":true}"#),
                Cmd::ForceBadPin => pin_line("generateKey", BAD),
                Cmd::ForceGoodPin => pin_line("generateKey", PIN),
                Cmd::GetPublicKey => hsm_line("getPublicKey", "{}"),
                Cmd::UnlockGood => pin_line("unlock", PIN),
                Cmd::UnlockBad => pin_line("unlock", BAD),
                Cmd::Lock => hsm_line("lock", "{}"),
                Cmd::SetTime => set_time_line(NOW),
                Cmd::Status => hsm_line("status", "{}"),
                Cmd::ChangePinGood => pin_line("changePin", PIN),
                Cmd::ChangePinBad => pin_line("changePin", BAD),
                Cmd::AddEntropy => hsm_line("addEntropy", r#"{"hex":"00ff"}"#),
                Cmd::SelfTest => hsm_line("selfTest", "{}"),
                Cmd::ResetBadConfirm => hsm_line(
                    "factoryReset",
                    &format!(r#"{{"confirm":"erase","pin":"{PIN}"}}"#),
                ),
                Cmd::ResetNoPin => hsm_line("factoryReset", r#"{"confirm":"ERASE"}"#),
                Cmd::ResetBadPin => pin_line("factoryReset", BAD),
                Cmd::ResetGoodPin => pin_line("factoryReset", PIN),
                Cmd::RebootNoPin => hsm_line("rebootBootloader", "{}"),
                Cmd::RebootBadPin => pin_line("rebootBootloader", BAD),
                Cmd::RebootGoodPin => pin_line("rebootBootloader", PIN),
            }
        }
    }

    /// The outcome class of one cell. Everything except the last six leaves the
    /// device as it was.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Out {
        /// Accepted, nothing changes.
        Ok,
        /// Accepted, a reboot to the bootloader becomes pending.
        Reboot,
        /// Refused with this management error code.
        No(&'static str),
        /// Refused because no key can be served; which code says so is not
        /// pinned.
        NoKey,
        /// Refused on the signer path.
        NoSigner,
        /// ERR_BAD_PIN, costing exactly one attempt and nothing else.
        BadPin,
        InitDev,
        InitProd,
        NewKey,
        Unlocks,
        Locks,
        NewPin,
        Erases,
    }

    fn matrix() -> Vec<(Cmd, [Out; 8])> {
        use Out::*;
        const NI: Out = No("ERR_NOT_INIT");
        const AI: Out = No("ERR_ALREADY_INIT");
        const MODE: Out = No("ERR_BAD_MODE");
        const REQ: Out = No("ERR_BAD_REQUEST");
        const EXISTS: Out = No("ERR_KEY_EXISTS");
        const LK: Out = No("ERR_LOCKED");
        const LO: Out = No("ERR_LOCKED_OUT");
        const FL: Out = No("ERR_FLASH");
        const NS: Out = NoSigner;
        #[rustfmt::skip]
        let rows = vec![
            // command            uninit    devNoKey  devKey    prodLocked prodReady lockedOut wiped     fault
            (Cmd::LoadKeySigner,  [NS,       NS,       Ok,       NS,        Ok,       NS,       NS,       NS]),
            (Cmd::Sign,           [NS,       NS,       Ok,       NS,        Ok,       NS,       NS,       NS]),
            (Cmd::Ping,           [Ok,       Ok,       Ok,       Ok,        Ok,       Ok,       Ok,       Ok]),
            (Cmd::Metrics,        [Ok,       Ok,       Ok,       Ok,        Ok,       Ok,       Ok,       Ok]),
            (Cmd::InitDev,        [InitDev,  AI,       AI,       AI,        AI,       AI,       AI,       FL]),
            (Cmd::InitProd,       [InitProd, AI,       AI,       AI,        AI,       AI,       AI,       FL]),
            (Cmd::GenerateKey,    [NI,       NewKey,   EXISTS,   LK,        EXISTS,   LK,       LK,       FL]),
            (Cmd::ForceNoPin,     [NI,       NewKey,   NewKey,   LK,        REQ,      LK,       LK,       FL]),
            (Cmd::ForceBadPin,    [NI,       NewKey,   NewKey,   LK,        BadPin,   LK,       LK,       FL]),
            (Cmd::ForceGoodPin,   [NI,       NewKey,   NewKey,   LK,        NewKey,   LK,       LK,       FL]),
            (Cmd::GetPublicKey,   [NoKey,    NoKey,    Ok,       Ok,        Ok,       Ok,       NoKey,    NoKey]),
            (Cmd::UnlockGood,     [NI,       MODE,     MODE,     Unlocks,   Ok,       LO,       LO,       FL]),
            (Cmd::UnlockBad,      [NI,       MODE,     MODE,     BadPin,    BadPin,   LO,       LO,       FL]),
            (Cmd::Lock,           [NI,       MODE,     MODE,     Ok,        Locks,    Ok,       Ok,       FL]),
            (Cmd::SetTime,        [Ok,       Ok,       Ok,       Ok,        Ok,       Ok,       Ok,       Ok]),
            (Cmd::Status,         [Ok,       Ok,       Ok,       Ok,        Ok,       Ok,       Ok,       Ok]),
            (Cmd::ChangePinGood,  [NI,       MODE,     MODE,     NewPin,    NewPin,   LO,       LO,       FL]),
            (Cmd::ChangePinBad,   [NI,       MODE,     MODE,     BadPin,    BadPin,   LO,       LO,       FL]),
            (Cmd::AddEntropy,     [Ok,       Ok,       Ok,       Ok,        Ok,       Ok,       Ok,       Ok]),
            (Cmd::SelfTest,       [Ok,       Ok,       Ok,       Ok,        Ok,       Ok,       Ok,       Ok]),
            (Cmd::ResetBadConfirm,[REQ,      REQ,      REQ,      REQ,       REQ,      REQ,      REQ,      REQ]),
            (Cmd::ResetNoPin,     [Erases,   Erases,   Erases,   REQ,       REQ,      LO,       LO,       FL]),
            (Cmd::ResetBadPin,    [Erases,   Erases,   Erases,   BadPin,    BadPin,   LO,       LO,       FL]),
            (Cmd::ResetGoodPin,   [Erases,   Erases,   Erases,   Erases,    Erases,   LO,       LO,       FL]),
            (Cmd::RebootNoPin,    [Reboot,   Reboot,   Reboot,   REQ,       REQ,      LO,       LO,       FL]),
            (Cmd::RebootBadPin,   [Reboot,   Reboot,   Reboot,   BadPin,    BadPin,   LO,       LO,       FL]),
            (Cmd::RebootGoodPin,  [Reboot,   Reboot,   Reboot,   Reboot,    Reboot,   LO,       LO,       FL]),
        ];
        rows
    }

    /// The only cells the boot-latched physical recovery strap changes. A
    /// recovery boot never reaches prodReady, so that column has no strap form.
    fn recovery_overrides() -> Vec<(Cmd, St, Out)> {
        let mut cells = vec![
            (Cmd::LoadKeySigner, St::DevKey, Out::NoSigner),
            (Cmd::Sign, St::DevKey, Out::NoSigner),
            (
                Cmd::UnlockGood,
                St::ProdLocked,
                Out::No("ERR_RECOVERY_BOOT"),
            ),
            (Cmd::UnlockBad, St::ProdLocked, Out::No("ERR_RECOVERY_BOOT")),
        ];
        for st in [St::ProdLocked, St::LockedOut, St::LockedOutWiped, St::Fault] {
            for cmd in [Cmd::ResetNoPin, Cmd::ResetBadPin, Cmd::ResetGoodPin] {
                // prodLocked with the right PIN erases either way.
                if !(cmd == Cmd::ResetGoodPin && st == St::ProdLocked) {
                    cells.push((cmd, st, Out::Erases));
                }
            }
            for cmd in [Cmd::RebootNoPin, Cmd::RebootBadPin, Cmd::RebootGoodPin] {
                if !(cmd == Cmd::RebootGoodPin && st == St::ProdLocked) {
                    cells.push((cmd, st, Out::Reboot));
                }
            }
        }
        cells
    }

    /// The flash image a session in state st boots from.
    fn state_image(st: St) -> Vec<u8> {
        let mut h = boot();
        set_clock(&mut h);
        match st {
            St::Uninit => {}
            St::DevNoKey | St::DevKey => {
                call(&mut h, &Cmd::InitDev.line());
                if st == St::DevKey {
                    call(&mut h, &Cmd::GenerateKey.line());
                }
            }
            St::ProdLocked | St::ProdReady | St::Fault => {
                call(
                    &mut h,
                    &hsm_line(
                        "init",
                        &format!(r#"{{"mode":"prod","pin":"{PIN}","maxRetries":3}}"#),
                    ),
                );
                if st == St::Fault {
                    h.flash.corrupt(Region::ConfigA, 20, 0x00);
                    h.flash.corrupt(Region::ConfigB, 0, 0x00);
                }
            }
            St::LockedOut | St::LockedOutWiped => {
                let wipe = st == St::LockedOutWiped;
                call(
                    &mut h,
                    &hsm_line(
                        "init",
                        &format!(
                            r#"{{"mode":"prod","pin":"{PIN}","maxRetries":1,"wipeOnLockout":{wipe}}}"#
                        ),
                    ),
                );
                call(&mut h, &pin_line("unlock", BAD));
            }
        }
        h.flash.snapshot()
    }

    fn enter_state(st: St, image: &[u8], recovery: bool) -> MockHsm {
        let mut flash = MockFlash::new();
        assert!(flash.restore(image));
        let mut h = Hsm::boot(MockEntropy::new(0x5EED), MockClock::new(), flash);
        h.set_physical_recovery_authorized(recovery);
        set_clock(&mut h);
        if st == St::ProdReady {
            unlock(&mut h);
        }
        let expected = match st {
            St::Uninit => DeviceState::Uninitialized,
            St::DevNoKey | St::DevKey => DeviceState::DevReady,
            St::ProdLocked => DeviceState::ProdLocked,
            St::ProdReady => DeviceState::ProdReady,
            St::LockedOut | St::LockedOutWiped => DeviceState::LockedOut,
            St::Fault => DeviceState::StorageFault,
        };
        assert_eq!(h.state(), expected, "{st:?}");
        h
    }

    fn check_cell(cmd: Cmd, st: St, recovery: bool, want: Out, image: &[u8]) {
        let ctx = format!("{cmd:?} in {st:?}, recovery {recovery}, want {want:?}");
        let mut h = enter_state(st, image, recovery);
        let status = status_of(&mut h);
        let public_key = public_key_of(&mut h);
        let flash = h.flash.snapshot();

        let r = call(&mut h, &cmd.line());
        let rebooting = h.take_reboot_requested();
        assert_eq!(rebooting, want == Out::Reboot, "{ctx}: reboot flag, {r}");

        let after = status_of(&mut h);
        let after_key = public_key_of(&mut h);
        let unchanged = |h: &MockHsm| {
            assert_eq!(after, status, "{ctx}: status, {r}");
            assert_eq!(after_key, public_key, "{ctx}: public key, {r}");
            assert!(h.flash.snapshot() == flash, "{ctx}: flash changed, {r}");
        };
        let state = after["state"].as_str().unwrap();
        match want {
            Out::Ok => {
                assert!(succeeded(&r), "{ctx}: {r}");
                unchanged(&h);
                match cmd {
                    Cmd::Ping => assert_eq!(
                        r["pong"]["signerLoaded"],
                        matches!(st, St::DevKey | St::ProdReady) && !recovery,
                        "{ctx}"
                    ),
                    Cmd::Sign => assert!(r["signSshKey"]["signed_key"].is_string(), "{ctx}: {r}"),
                    Cmd::SelfTest => {
                        assert_eq!(r["hsm"]["selfTest"]["ok"], st != St::Fault, "{ctx}: {r}")
                    }
                    _ => {}
                }
            }
            Out::Reboot => {
                assert_eq!(r["hsm"]["rebootBootloader"]["ok"], true, "{ctx}: {r}");
                // Nothing secret stays in RAM; what persists is untouched.
                let locked = match status["state"].as_str() {
                    Some("prodReady") => "prodLocked".into(),
                    _ => status["state"].clone(),
                };
                assert_eq!(after["state"], locked, "{ctx}");
                assert_eq!(after["unlocked"], false, "{ctx}");
                assert_no_live_secrets(&h, &ctx);
                assert!(!h.drbg.is_seeded(), "{ctx}: DRBG state kept");
                assert_eq!(after["retryRemaining"], status["retryRemaining"], "{ctx}");
                assert_eq!(after_key, public_key, "{ctx}");
                assert!(h.flash.snapshot() == flash, "{ctx}: flash changed");
            }
            Out::No(code) => {
                assert_eq!(error_code(&r), code, "{ctx}: {r}");
                unchanged(&h);
            }
            Out::NoKey => {
                assert!(
                    matches!(error_code(&r), "ERR_NO_KEY" | "ERR_FLASH"),
                    "{ctx}: {r}"
                );
                unchanged(&h);
            }
            Out::NoSigner => {
                assert_eq!(r["error"], NO_SIGNER, "{ctx}: {r}");
                assert!(r.get("signSshKey").is_none(), "{ctx}: {r}");
                unchanged(&h);
            }
            Out::BadPin => {
                assert_eq!(error_code(&r), "ERR_BAD_PIN", "{ctx}: {r}");
                assert_eq!(r["hsm"]["error"]["remainingAttempts"], 2, "{ctx}");
                let mut spent = status.clone();
                spent["retryRemaining"] = 2.into();
                assert_eq!(after, spent, "{ctx}");
                assert_eq!(after_key, public_key, "{ctx}");
            }
            Out::InitDev | Out::InitProd => {
                assert!(succeeded(&r), "{ctx}: {r}");
                let prod = want == Out::InitProd;
                assert_eq!(state, if prod { "prodLocked" } else { "devReady" }, "{ctx}");
                assert_eq!(after["keyPresent"], prod, "{ctx}");
                assert_eq!(after["unlocked"], false, "{ctx}");
                assert_no_live_secrets_after_init(&h, prod, &ctx);
            }
            Out::NewKey => {
                assert!(succeeded(&r), "{ctx}: {r}");
                let new_key = &r["hsm"]["generateKey"]["publicKey"];
                assert!(new_key.is_string(), "{ctx}: {r}");
                assert_eq!(
                    &after_key["hsm"]["getPublicKey"]["publicKey"], new_key,
                    "{ctx}"
                );
                assert_ne!(after_key, public_key, "{ctx}");
                assert_eq!(after["state"], status["state"], "{ctx}");
                assert_eq!(after["keyPresent"], true, "{ctx}");
                assert_eq!(after["retryRemaining"], status["retryRemaining"], "{ctx}");
            }
            Out::Unlocks | Out::Locks => {
                assert!(succeeded(&r), "{ctx}: {r}");
                let opens = want == Out::Unlocks;
                assert_eq!(
                    state,
                    if opens { "prodReady" } else { "prodLocked" },
                    "{ctx}"
                );
                assert_eq!(after["unlocked"], opens, "{ctx}");
                if !opens {
                    assert_no_live_secrets(&h, &ctx);
                }
                assert_eq!(after_key, public_key, "{ctx}");
                assert!(h.flash.snapshot() == flash, "{ctx}: flash changed");
            }
            Out::NewPin => {
                assert!(succeeded(&r), "{ctx}: {r}");
                assert_eq!(after, status, "{ctx}: a PIN change keeps the lock state");
                assert_eq!(after_key, public_key, "{ctx}");
                call(&mut h, &Cmd::Lock.line());
                if recovery {
                    // Only a boot without the strap unlocks.
                    h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
                }
                let u = call(&mut h, &pin_line("unlock", NEW_PIN));
                assert_eq!(u["hsm"]["unlock"]["ok"], true, "{ctx}: {u}");
            }
            Out::Erases => {
                assert_eq!(r["hsm"]["factoryReset"]["ok"], true, "{ctx}: {r}");
                assert_eq!(state, "uninitialized", "{ctx}");
                assert_eq!(after["keyPresent"], false, "{ctx}");
                assert!(after.get("retryRemaining").is_none(), "{ctx}");
                assert_eq!(error_code(&after_key), "ERR_NO_KEY", "{ctx}");
                assert_eq!(after["clockSet"], false, "{ctx}");
                assert_no_live_secrets(&h, &ctx);
                assert_eq!(
                    storage::KEY
                        .read_latest_fail_closed(&mut h.flash, &mock_key())
                        .map(authentic),
                    Ok(None)
                );
                assert_eq!(
                    storage::CONFIG
                        .read_latest_fail_closed(&mut h.flash, &mock_key())
                        .map(authentic),
                    Ok(None)
                );
            }
        }
    }

    fn assert_no_live_secrets_after_init(h: &MockHsm, prod: bool, context: &str) {
        assert!(h.ca.is_none(), "{context}: live CA key");
        if prod {
            assert_no_live_secrets(h, context);
        }
    }

    // Breaks if any handler's state gate, PIN gate or strap gate changes, e.g.
    // generateKey accepting prodLocked, or recovery letting unlock skip the PIN.
    #[test]
    fn every_command_in_every_state_has_the_documented_outcome() {
        let rows = matrix();
        let overrides = recovery_overrides();
        let images: Vec<Vec<u8>> = St::ALL.iter().map(|&st| state_image(st)).collect();
        for &cmd in Cmd::ALL {
            let mut found = rows.iter().filter(|(c, _)| *c == cmd);
            let (_, row) = found.next().unwrap_or_else(|| panic!("no row for {cmd:?}"));
            assert!(found.next().is_none(), "two rows for {cmd:?}");
            for (column, &st) in St::ALL.iter().enumerate() {
                check_cell(cmd, st, false, row[column], &images[column]);
                if st == St::ProdReady {
                    continue;
                }
                let with_strap = overrides
                    .iter()
                    .find(|(c, s, _)| *c == cmd && *s == st)
                    .map(|&(_, _, out)| out);
                assert_ne!(
                    with_strap,
                    Some(row[column]),
                    "idle override {cmd:?} {st:?}"
                );
                check_cell(
                    cmd,
                    st,
                    true,
                    with_strap.unwrap_or(row[column]),
                    &images[column],
                );
            }
        }
    }

    // ---- PIN accounting shared by every command that takes a PIN ------------

    /// Whether command verifies a PIN in the device's current state.
    fn verifies_pin(command: &str, state: DeviceState) -> bool {
        match command {
            "unlock" => state == DeviceState::ProdLocked,
            "generateKey" => state == DeviceState::ProdReady,
            _ => matches!(state, DeviceState::ProdLocked | DeviceState::ProdReady),
        }
    }

    // Breaks if any PIN command gets its own counter or backoff, skips the
    // shared gate, or does not tick.
    #[test]
    fn all_pin_commands_draw_on_one_retry_budget_and_backoff() {
        let mut h = prod_device(6, false);
        unlock(&mut h);
        let sequence = [
            "changePin",
            "generateKey",
            "factoryReset",
            "rebootBootloader",
            "unlock",
            "changePin",
        ];
        for (i, command) in sequence.into_iter().enumerate() {
            if command == "unlock" {
                call(&mut h, &hsm_line("lock", "{}"));
            }
            let used = i + 1;
            let r = call(&mut h, &pin_line(command, BAD));
            let code = if used == 6 {
                "ERR_LOCKED_OUT"
            } else {
                "ERR_BAD_PIN"
            };
            assert_eq!(error_code(&r), code, "guess {used} via {command}: {r}");
            assert_eq!(r["hsm"]["error"]["remainingAttempts"], 6 - used);
            assert_eq!(attempts(&mut h), used, "{command}");
            if used == 6 {
                break;
            }
            assert_eq!(r["hsm"]["error"]["backoffMs"], 250u32 << i, "{command}");
            // Switching to another command does not skip the delay, even with
            // the right PIN.
            for other in PIN_COMMANDS {
                if !verifies_pin(other, h.state()) {
                    continue;
                }
                let state = h.state();
                let busy = call(&mut h, &pin_line(other, PIN));
                assert_eq!(
                    error_code(&busy),
                    "ERR_BUSY",
                    "{command} then {other}: {busy}"
                );
                assert_eq!(busy["hsm"]["error"]["remainingAttempts"], 6 - used);
                assert_eq!(attempts(&mut h), used, "a busy answer is free");
                assert_eq!(h.state(), state);
            }
            assert!(!h.take_reboot_requested());
            advance(&mut h, 30);
        }
        assert_eq!(h.state(), DeviceState::LockedOut);
    }

    // Breaks if the last wrong attempt through some command does not enter
    // lockout, drop the session, or honour wipeOnLockout.
    #[test]
    fn the_last_wrong_pin_locks_out_whichever_command_spends_it() {
        for wipe in [false, true] {
            for command in PIN_COMMANDS {
                let ctx = format!("{command}, wipe {wipe}");
                let mut h = prod_device(2, wipe);
                set_clock(&mut h);
                unlock(&mut h);
                call(&mut h, &pin_line("changePin", BAD));
                advance(&mut h, 30);
                if command == "unlock" {
                    call(&mut h, &hsm_line("lock", "{}"));
                }
                let r = call(&mut h, &pin_line(command, BAD));
                assert_eq!(error_code(&r), "ERR_LOCKED_OUT", "{ctx}: {r}");
                assert_eq!(h.state(), DeviceState::LockedOut, "{ctx}");
                assert_eq!(attempts(&mut h), 2, "{ctx}");
                assert!(!h.take_reboot_requested(), "{ctx}");
                assert_no_live_secrets(&h, &ctx);
                assert_eq!(call(&mut h, &sign_request("1h"))["error"], NO_SIGNER);
                assert_eq!(status_of(&mut h)["keyPresent"], !wipe, "{ctx}");
                assert_eq!(
                    storage::KEY
                        .read_latest(&mut h.flash, &mock_key())
                        .map(authentic)
                        .unwrap()
                        .is_none(),
                    wipe,
                    "{ctx}"
                );
            }
        }
    }

    // Breaks on an off-by-one in either direction of the attempts >= maxRetries
    // comparison, or if the budget is held in a type that wraps at 255.
    #[test]
    fn exactly_max_retries_wrong_guesses_are_allowed() {
        for max in [1u8, 2, 255] {
            let mut h = prod_device(max, false);
            let guesses = max.min(2);
            // Spend all but the last guesses directly, to keep 255 cheap.
            for _ in 0..max - guesses {
                pin::tick(&mut h.flash).unwrap();
            }
            for left in (0..guesses).rev() {
                advance(&mut h, 30);
                let r = call(&mut h, &pin_line("unlock", BAD));
                let code = if left == 0 {
                    "ERR_LOCKED_OUT"
                } else {
                    "ERR_BAD_PIN"
                };
                assert_eq!(error_code(&r), code, "max {max}, {left} left: {r}");
                assert_eq!(r["hsm"]["error"]["remainingAttempts"], left, "max {max}");
            }
            assert_eq!(attempts(&mut h), usize::from(max), "max {max}");
            advance(&mut h, 30);
            let r = call(&mut h, &pin_line("unlock", PIN));
            assert_eq!(error_code(&r), "ERR_LOCKED_OUT", "max {max}: {r}");
            assert_eq!(attempts(&mut h), usize::from(max), "max {max}");
        }
    }

    // Breaks if the last permitted attempt is refused before the PIN is
    // checked, or success does not reset the counter.
    #[test]
    fn the_right_pin_on_the_last_allowed_attempt_unlocks_and_restores_the_budget() {
        for max in [1u8, 2, 255] {
            let mut h = prod_device(max, true);
            for _ in 1..max {
                pin::tick(&mut h.flash).unwrap();
            }
            advance(&mut h, 30);
            unlock(&mut h);
            assert_eq!(h.state(), DeviceState::ProdReady, "max {max}");
            assert_eq!(attempts(&mut h), 0, "max {max}");
            assert_eq!(status_of(&mut h)["retryRemaining"], max);
        }
    }

    // Breaks if changePin, rebootBootloader or a failed factoryReset installs
    // the verified key the way unlock does.
    #[test]
    fn the_right_pin_outside_unlock_leaves_a_locked_device_locked() {
        let mut h = prod_device(5, false);
        set_clock(&mut h);
        let still_locked = |h: &mut MockHsm, step: &str| {
            assert_eq!(h.state(), DeviceState::ProdLocked, "{step}");
            assert_no_live_secrets(h, step);
            assert_eq!(status_of(h)["unlocked"], false, "{step}");
            let g = call(h, &hsm_line("generateKey", r#"{"force":true}"#));
            assert_eq!(error_code(&g), "ERR_LOCKED", "{step}: {g}");
            assert_eq!(call(h, &sign_request("1h"))["error"], NO_SIGNER, "{step}");
        };

        let r = call(&mut h, &pin_line("changePin", PIN));
        assert_eq!(r["hsm"]["changePin"]["ok"], true, "{r}");
        still_locked(&mut h, "changePin");
        let r = call(&mut h, &pin_line("rebootBootloader", NEW_PIN));
        assert_eq!(r["hsm"]["rebootBootloader"]["ok"], true, "{r}");
        still_locked(&mut h, "rebootBootloader");
        let r = call(&mut h, &pin_line("generateKey", NEW_PIN));
        assert_eq!(error_code(&r), "ERR_LOCKED", "{r}");
        still_locked(&mut h, "generateKey");
        h.flash.set_erase_fault(true);
        let r = call(&mut h, &pin_line("factoryReset", NEW_PIN));
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        still_locked(&mut h, "failed factoryReset");
    }

    // Breaks if an argument check moves after verify_pin, so that a request
    // that can never succeed still costs an attempt.
    #[test]
    fn requests_refused_before_the_pin_check_spend_no_attempt() {
        let long = "x".repeat(PIN_MAX + 1);
        let lines = [
            hsm_line("factoryReset", r#"{"confirm":"erase","pin":"wrongpin"}"#),
            hsm_line("factoryReset", r#"{"pin":"wrongpin"}"#),
            hsm_line("factoryReset", r#"{"confirm":"ERASE"}"#),
            hsm_line("changePin", r#"{"currentPin":"wrongpin","newPin":"short"}"#),
            hsm_line(
                "changePin",
                &format!(r#"{{"currentPin":"wrongpin","newPin":"{long}"}}"#),
            ),
            hsm_line("changePin", r#"{"currentPin":"wrongpin"}"#),
            hsm_line("rebootBootloader", "{}"),
            hsm_line("rebootBootloader", r#"{"pin":null}"#),
            hsm_line("generateKey", r#"{"force":true}"#),
            hsm_line("generateKey", r#"{"pin":"wrongpin"}"#),
        ];
        let mut h = prod_device(1, true);
        for ready in [false, true] {
            if ready {
                unlock(&mut h);
            }
            let state = h.state();
            let flash = h.flash.snapshot();
            for line in &lines {
                let r = call(&mut h, line);
                assert!(!succeeded(&r), "{line}: {r}");
                assert_eq!(h.state(), state, "{line}");
                assert!(h.flash.snapshot() == flash, "{line}: flash changed");
            }
        }
    }

    // Breaks if verify_pin trusts the in-memory state instead of the persisted
    // count, or derives before comparing it with the budget.
    #[test]
    fn a_spent_budget_stops_every_pin_command_before_the_pin_is_checked() {
        for command in PIN_COMMANDS {
            let mut h = prod_device(3, false);
            if command != "unlock" {
                unlock(&mut h);
            }
            for _ in 0..3 {
                pin::tick(&mut h.flash).unwrap();
            }
            let flash = h.flash.snapshot();
            let r = call(&mut h, &pin_line(command, PIN));
            assert_eq!(error_code(&r), "ERR_LOCKED_OUT", "{command}: {r}");
            assert_eq!(h.state(), DeviceState::LockedOut, "{command}");
            assert_no_live_secrets(&h, command);
            assert!(h.flash.snapshot() == flash, "{command}: flash changed");
            assert!(!h.take_reboot_requested());
        }
    }

    // Breaks if boot stops reconstructing the delay from the persisted count,
    // whichever command left it there.
    #[test]
    fn backoff_left_by_any_pin_command_holds_after_a_reboot() {
        for command in PIN_COMMANDS {
            let mut h = prod_device(5, false);
            if command == "generateKey" {
                unlock(&mut h);
            }
            let r = call(&mut h, &pin_line(command, BAD));
            assert_eq!(error_code(&r), "ERR_BAD_PIN", "{command}: {r}");

            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
            for other in ["unlock", "changePin", "factoryReset", "rebootBootloader"] {
                let busy = call(&mut h, &pin_line(other, PIN));
                assert_eq!(error_code(&busy), "ERR_BUSY", "{command}/{other}: {busy}");
                assert_eq!(attempts(&mut h), 1);
            }
            advance(&mut h, 1);
            unlock(&mut h);
        }
    }

    // ---- session hygiene ----------------------------------------------------

    #[derive(Debug, Clone, Copy)]
    enum SessionEnd {
        Lock,
        TransportReset,
        LockoutKeepingKey,
        LockoutWiping,
        FactoryReset,
        FailedFactoryReset,
        StorageFault,
    }

    // Breaks if any way of ending a session leaves ca, wrap_kek or wrap_salt
    // set, or a state from which the signer or generateKey still works.
    #[test]
    fn nothing_signs_or_generates_after_the_session_ends() {
        use SessionEnd::*;
        for end in [
            Lock,
            TransportReset,
            LockoutKeepingKey,
            LockoutWiping,
            FactoryReset,
            FailedFactoryReset,
            StorageFault,
        ] {
            let ctx = format!("{end:?}");
            // One retry for the lockout cases; a failed reset cannot clear the
            // counter, so the others need some budget left.
            let budget = if matches!(end, LockoutKeepingKey | LockoutWiping) {
                1
            } else {
                3
            };
            let mut h = prod_device(budget, matches!(end, LockoutWiping));
            set_clock(&mut h);
            unlock(&mut h);
            assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());
            let key = public_key_of(&mut h);

            let (state, key_served) = match end {
                Lock => {
                    call(&mut h, &hsm_line("lock", "{}"));
                    ("prodLocked", true)
                }
                TransportReset => {
                    h.relock_on_transport_reset();
                    ("prodLocked", true)
                }
                LockoutKeepingKey | LockoutWiping => {
                    call(&mut h, &pin_line("changePin", BAD));
                    ("lockedOut", matches!(end, LockoutKeepingKey))
                }
                FactoryReset => {
                    call(&mut h, &pin_line("factoryReset", PIN));
                    ("uninitialized", false)
                }
                FailedFactoryReset => {
                    h.flash.set_erase_fault(true);
                    call(&mut h, &pin_line("factoryReset", PIN));
                    ("prodLocked", true)
                }
                StorageFault => {
                    // A failed reset reloads from flash; an unreadable config
                    // then puts the running session into storageFault.
                    h.flash.set_erase_fault(true);
                    h.flash.set_read_fault(Some(Region::ConfigA));
                    call(&mut h, &pin_line("factoryReset", PIN));
                    ("storageFault", false)
                }
            };

            assert_no_live_secrets(&h, &ctx);
            let s = status_of(&mut h);
            assert_eq!(s["state"], state, "{ctx}");
            assert_eq!(s["unlocked"], false, "{ctx}");
            assert_eq!(s["keyPresent"], key_served, "{ctx}");
            assert_eq!(call(&mut h, &sign_request("1h"))["error"], NO_SIGNER);
            let load = call(&mut h, r#"{"loadKeySigner":{}}"#);
            assert_eq!(load["error"], NO_SIGNER, "{ctx}");
            assert_eq!(
                call(&mut h, r#"{"ping":{}}"#)["pong"]["signerLoaded"],
                false
            );
            let served = public_key_of(&mut h);
            if key_served {
                assert_eq!(served, key, "{ctx}");
            } else {
                assert!(!succeeded(&served), "{ctx}: {served}");
            }
            let g = call(&mut h, &hsm_line("generateKey", r#"{"force":true}"#));
            assert!(!succeeded(&g), "{ctx}: {g}");
        }
    }

    // Breaks if relock_on_transport_reset starts dropping the dev-mode key,
    // which has no unlock that could bring it back.
    #[test]
    fn a_transport_reset_leaves_a_dev_signer_loaded() {
        let mut h = enter_state(St::DevKey, &state_image(St::DevKey), false);
        h.relock_on_transport_reset();
        assert_eq!(h.state(), DeviceState::DevReady);
        assert_eq!(status_of(&mut h)["unlocked"], true);
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());
    }

    // Breaks if clearing the pending reboot moves inside the production-only
    // branch of relock_on_transport_reset.
    #[test]
    fn a_transport_reset_drops_a_pending_reboot_in_every_state() {
        for &st in St::ALL {
            // The strap, except where it would leave the state unreachable.
            let (recovery, cmd) = match st {
                St::ProdReady => (false, Cmd::RebootGoodPin),
                _ => (true, Cmd::RebootNoPin),
            };
            let mut h = enter_state(st, &state_image(st), recovery);
            let r = call(&mut h, &cmd.line());
            assert_eq!(r["hsm"]["rebootBootloader"]["ok"], true, "{st:?}: {r}");
            h.relock_on_transport_reset();
            assert!(!h.take_reboot_requested(), "{st:?}");
        }
    }

    // Breaks if any wire field (force, recovery, ...) feeds
    // physical_recovery_authorized or is honoured in its place.
    #[test]
    fn no_request_can_grant_physical_recovery() {
        let inventions = [
            r#""physicalRecovery":true"#,
            r#""physical_recovery":true"#,
            r#""physicalRecoveryAuthorized":true"#,
            r#""recovery":true"#,
            r#""force":true"#,
            r#""gpio15":0"#,
        ];
        let gated = [
            ("factoryReset", r#""confirm":"ERASE""#),
            ("rebootBootloader", ""),
        ];
        for st in [St::ProdReady, St::LockedOut, St::Fault] {
            let mut h = enter_state(st, &state_image(st), false);
            let flash = h.flash.snapshot();
            let status = status_of(&mut h);
            for field in inventions {
                let mut lines = vec![
                    format!("{{{field}}}"),
                    format!(r#"{{{field},"hsm":{{"status":{{}}}}}}"#),
                    format!(r#"{{"hsm":{{{field}}}}}"#),
                    format!(r#"{{"hsm":{{"setTime":{{"unixSeconds":{NOW},{field}}}}}}}"#),
                ];
                for (command, required) in gated {
                    let comma = if required.is_empty() { "" } else { "," };
                    let body = format!("{{{required}{comma}{field}}}");
                    lines.push(hsm_line(command, &body));
                    lines.push(format!(
                        r#"{{{field},"hsm":{{{field},"{command}":{body}}}}}"#
                    ));
                }
                for line in &lines {
                    let r = call(&mut h, line);
                    assert!(!h.physical_recovery_authorized, "{st:?} {line}");
                    assert!(!h.take_reboot_requested(), "{st:?} {line}: {r}");
                    assert!(r["hsm"].get("factoryReset").is_none(), "{st:?} {line}: {r}");
                }
            }
            if st == St::ProdReady {
                let r = call(&mut h, &Cmd::ForceNoPin.line());
                assert_eq!(error_code(&r), "ERR_BAD_REQUEST", "{r}");
            }
            assert_eq!(status_of(&mut h), status, "{st:?}");
            assert!(h.flash.snapshot() == flash, "{st:?}: flash changed");
        }
    }

    // ---- request shape ------------------------------------------------------

    /// A device with a live key in the given state and the clock set.
    fn signing_device(st: St) -> MockHsm {
        enter_state(st, &state_image(st), false)
    }

    /// Feed line and require that nothing about the device changed.
    fn refused_without_effect(h: &mut MockHsm, line: &[u8]) -> Value {
        let status = status_of(h);
        let key = public_key_of(h);
        let flash = h.flash.snapshot();
        let out = h.process_line(line);
        let shown = String::from_utf8_lossy(&line[..line.len().min(120)]).into_owned();
        assert!(!h.take_reboot_requested(), "{shown}");
        assert_eq!(status_of(h), status, "{shown}");
        assert_eq!(public_key_of(h), key, "{shown}");
        assert!(h.flash.snapshot() == flash, "{shown}: flash changed");
        serde_json::from_slice(&out).expect("response is valid JSON")
    }

    // Breaks if the parser starts accepting a second command, a repeated key,
    // trailing bytes, a BOM or an array, or runs one of two commands.
    #[test]
    fn malformed_request_shapes_are_refused_without_effect() {
        const RESET: &str = r#"{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"hunter2pw"}}}"#;
        let multiple = "multiple request variants set; expected exactly one";
        let unexpected = "unexpected command";
        let object = "json.Unmarshal failed: request must be a JSON object";
        let top_level: Vec<(String, &str)> = vec![
            (
                r#"{"ping":{},"hsm":{"factoryReset":{"confirm":"ERASE"}}}"#.into(),
                multiple,
            ),
            (
                r#"{"loadKeySigner":{},"getEnclaveMetrics":{}}"#.into(),
                multiple,
            ),
            (
                sign_request("1h").replacen('{', r#"{"hsm":{"lock":{}},"#, 1),
                multiple,
            ),
            (r#"{}"#.into(), unexpected),
            (r#"{"ping":null}"#.into(), unexpected),
            (r#"{"hsm":null}"#.into(), unexpected),
            (
                r#"{"HSM":{"lock":{}}}"#.into(),
                r#"invalid request: unknown field "HSM""#,
            ),
            (String::new(), object),
            (" \t\r\n ".into(), object),
            (format!("\u{feff}{RESET}"), object),
            (format!("\0{RESET}"), object),
            (format!("[{RESET}]"), object),
            ("42".into(), object),
        ];
        // serde's own messages: only the part that names the fault is pinned.
        let parse_errors: Vec<(String, &str)> =
            vec![
            (format!("{RESET}\0"), "trailing characters"),
            (format!("{RESET} x"), "trailing characters"),
            (format!("{RESET}{RESET}"), "trailing characters"),
            (RESET.replace("ERASE", "ERASE\0"), "control character"),
            (r#"{"ping":{},"ping":{}}"#.into(), "duplicate field"),
            (r#"{"hsm":{"lock":{}},"hsm":{"lock":{}}}"#.into(), "duplicate field"),
            (r#"{"hsm":{"lock":{},"lock":{}}}"#.into(), "duplicate field"),
            (
                r#"{"hsm":{"factoryReset":{"confirm":"no","confirm":"ERASE","pin":"hunter2pw"}}}"#
                    .into(),
                "duplicate field",
            ),
            (RESET[..RESET.len() - 1].into(), "EOF"),
            ("{".into(), "EOF"),
        ];
        let management = [
            r#"{"hsm":{}}"#,
            r#"{"hsm":{"nope":{}}}"#,
            r#"{"hsm":{"status":{},"factoryReset":{"confirm":"ERASE","pin":"hunter2pw"}}}"#,
            r#"{"hsm":{"lock":{},"rebootBootloader":{"pin":"hunter2pw"}}}"#,
            r#"{"hsm":{"factoryReset":null}}"#,
        ];
        for st in [St::ProdReady, St::DevKey] {
            let mut h = signing_device(st);
            for (line, want) in &top_level {
                let r = refused_without_effect(&mut h, line.as_bytes());
                assert_eq!(r["error"], *want, "{st:?} {line:?}: {r}");
            }
            for (line, detail) in &parse_errors {
                let r = refused_without_effect(&mut h, line.as_bytes());
                let e = r["error"].as_str().unwrap_or_default();
                assert!(
                    e.starts_with("json.Unmarshal failed: ") && e.contains(detail),
                    "{st:?} {line:?}: {r}"
                );
            }
            for line in management {
                let r = refused_without_effect(&mut h, line.as_bytes());
                assert_eq!(error_code(&r), "ERR_BAD_REQUEST", "{st:?} {line}: {r}");
            }
        }
    }

    // Breaks if any variant or command field loses its object_only guard, so
    // that a scalar or a positional array is read as the command.
    #[test]
    fn every_variant_and_command_must_be_an_object() {
        let variants = [
            "loadKeySigner",
            "signSshKey",
            "ping",
            "getEnclaveMetrics",
            "hsm",
        ];
        let commands = [
            "init",
            "generateKey",
            "getPublicKey",
            "unlock",
            "lock",
            "setTime",
            "status",
            "changePin",
            "addEntropy",
            "selfTest",
            "factoryReset",
            "rebootBootloader",
        ];
        let wrong = [
            "0",
            "1.5",
            "true",
            "false",
            r#""ERASE""#,
            "[]",
            r#"["ERASE","hunter2pw"]"#,
            "[{}]",
        ];
        let mut h = signing_device(St::ProdReady);
        for value in wrong {
            let lines = variants
                .iter()
                .map(|v| format!(r#"{{"{v}":{value}}}"#))
                .chain(commands.iter().map(|c| hsm_line(c, value)));
            for line in lines {
                let r = refused_without_effect(&mut h, line.as_bytes());
                let e = r["error"].as_str().unwrap_or_default();
                assert!(
                    e.starts_with("json.Unmarshal failed: invalid "),
                    "{line}: {r}"
                );
            }
        }
    }

    // Breaks (by overflowing the stack) if a field becomes a recursive type
    // such as serde_json::Value with the recursion limit switched off.
    #[test]
    fn deeply_nested_input_is_answered_without_exhausting_the_stack() {
        let depth = 200_000;
        let open = "[".repeat(depth);
        let nested = format!("{open}{}", "]".repeat(depth));
        let mut h = signing_device(St::ProdReady);

        let unknown = format!(r#"{{"x":{nested}}}"#);
        let r = refused_without_effect(&mut h, unknown.as_bytes());
        assert_eq!(r["error"], r#"invalid request: unknown field "x""#);

        for line in [
            format!(r#"{{"ping":{nested}}}"#),
            format!(r#"{{"signSshKey":{{"principals":{nested}}}}}"#),
            format!(r#"{{"hsm":{{"unlock":{{"pin":{nested}}}}}}}"#),
            format!(r#"{{"x":{open}"#),
            format!("{open}{{}}"),
            r#"{"a":"#.repeat(depth),
        ] {
            let r = refused_without_effect(&mut h, line.as_bytes());
            let e = r["error"].as_str().unwrap_or_default();
            assert!(e.starts_with("json.Unmarshal failed: "), "{r}");
        }
    }

    // ---- deterministic fuzz -------------------------------------------------

    struct XorShift(u64);

    impl XorShift {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    fn mutate(rng: &mut XorShift, corpus: &[String]) -> Vec<u8> {
        const SYNTAX: &[u8] = b"{}[]\",:\\ 0123456789.-eEnulltruefalse\n\r\0";
        let mut line = corpus[rng.below(corpus.len())].clone().into_bytes();
        for _ in 0..rng.below(4) {
            let len = line.len();
            let at = rng.below(len + 1);
            match rng.below(7) {
                0 if at < len => line[at] ^= 1 << rng.below(8),
                1 => line.truncate(at),
                2 => {
                    let other = corpus[rng.below(corpus.len())].as_bytes();
                    let from = rng.below(other.len());
                    line.truncate(at);
                    line.extend_from_slice(&other[from..]);
                }
                3 => line.insert(at, rng.below(256) as u8),
                4 => {
                    let end = (at + 1 + rng.below(8)).min(len);
                    line.drain(at.min(end)..end);
                }
                5 if at < len => line[at] = SYNTAX[rng.below(SYNTAX.len())],
                _ => {
                    let other = corpus[rng.below(corpus.len())].as_bytes();
                    let from = rng.below(other.len());
                    let to = from + rng.below(other.len() - from);
                    line.splice(at..at, other[from..to].iter().copied());
                }
            }
        }
        if rng.below(16) == 0 {
            line = (0..rng.below(200)).map(|_| rng.below(256) as u8).collect();
            if rng.below(2) == 0 {
                line.insert(0, b'{');
            }
        }
        line
    }

    /// CONFIG_A, CONFIG_B, KEY_A and KEY_B within a flash snapshot.
    fn records(snapshot: &[u8]) -> &[u8] {
        &snapshot[2 * crate::hal::SECTOR_LEN..6 * crate::hal::SECTOR_LEN]
    }

    // Breaks if any malformed line can panic a handler, emit something that is
    // not one line of JSON, rewrite a key or config record, or unlock a
    // production device without the right PIN.
    #[test]
    fn mutated_requests_never_panic_break_framing_or_change_keys() {
        let harmless: Vec<String> = [
            Cmd::LoadKeySigner,
            Cmd::Sign,
            Cmd::Ping,
            Cmd::Metrics,
            Cmd::GetPublicKey,
            Cmd::UnlockBad,
            Cmd::Lock,
            Cmd::SetTime,
            Cmd::Status,
            Cmd::ChangePinBad,
            Cmd::AddEntropy,
            Cmd::SelfTest,
            Cmd::ResetBadConfirm,
            Cmd::RebootBadPin,
        ]
        .into_iter()
        .map(Cmd::line)
        .collect();
        // Refused in production without the right PIN, so safe to include
        // there; in dev or unprovisioned states they would be legitimate.
        let gated: Vec<String> = [
            Cmd::InitDev,
            Cmd::InitProd,
            Cmd::ForceNoPin,
            Cmd::ForceBadPin,
            Cmd::ResetNoPin,
            Cmd::ResetBadPin,
            Cmd::RebootNoPin,
        ]
        .into_iter()
        .map(Cmd::line)
        .collect();

        for st in [St::Uninit, St::DevKey, St::ProdLocked, St::ProdReady] {
            let prod = matches!(st, St::ProdLocked | St::ProdReady);
            let mut corpus = harmless.clone();
            if prod {
                corpus.extend(gated.iter().cloned());
            }
            let mut h = signing_device(st);
            let flash = h.flash.snapshot();
            let key = h.stored_ca;
            let mut rng = XorShift(0x9E37_79B9_7F4A_7C15 ^ st as u64);
            let mut unlocked = st == St::ProdReady;
            let mut accepted = 0;
            for i in 0..3000 {
                if i % 500 == 499 {
                    advance(&mut h, 60);
                }
                let line = mutate(&mut rng, &corpus);
                let out = h.process_line(&line);
                let shown = String::from_utf8_lossy(&line);
                assert!(!out.contains(&b'\n') && !out.contains(&b'\r'), "{shown:?}");
                let r: Value = serde_json::from_slice(&out).expect("response is valid JSON");
                assert!(r.is_object(), "{shown:?}: {r}");
                accepted += usize::from(succeeded(&r));

                assert_eq!(h.stored_ca, key, "{st:?} {shown:?}: {r}");
                match st {
                    St::Uninit => assert_eq!(h.state(), DeviceState::Uninitialized),
                    St::DevKey => {
                        assert_eq!(h.state(), DeviceState::DevReady);
                        // An accepted reboot forgets the signer: reboot.
                        if h.take_reboot_requested() {
                            assert!(h.ca.is_none(), "{shown:?}: {r}");
                            h = signing_device(st);
                        }
                        assert!(h.ca.is_some());
                    }
                    _ => {
                        assert!(!h.take_reboot_requested(), "{shown:?}: {r}");
                        let ready = h.state() == DeviceState::ProdReady;
                        assert!(unlocked || !ready, "{st:?} unlocked by {shown:?}: {r}");
                        assert!(ready || h.ca.is_none(), "{shown:?}: {r}");
                        unlocked = ready;
                    }
                }
                if i % 100 == 99 {
                    assert!(records(&h.flash.snapshot()) == records(&flash), "{st:?}");
                }
            }
            assert!(records(&h.flash.snapshot()) == records(&flash), "{st:?}");
            // The mutations still reach the handlers.
            assert!(accepted > 100, "{st:?}: only {accepted} accepted");
        }
    }

    // ---- keys, records and certificates -------------------------------------

    // Breaks if dev and prod ever wrap under the same KEK, e.g. production init
    // using dev_kek, or boot serving a key it did not unwrap.
    #[test]
    fn a_key_record_never_loads_under_the_other_modes_config() {
        let mut dev = enter_state(St::DevKey, &state_image(St::DevKey), false).flash;
        let mut prod = prod_device(5, false).flash;
        let dev_config = storage::CONFIG
            .read_latest(&mut dev, &mock_key())
            .map(authentic)
            .unwrap()
            .unwrap();
        let prod_config = storage::CONFIG
            .read_latest(&mut prod, &mock_key())
            .map(authentic)
            .unwrap()
            .unwrap();
        storage::CONFIG
            .write(&mut dev, &mock_key(), &prod_config)
            .unwrap();
        storage::CONFIG
            .write(&mut prod, &mock_key(), &dev_config)
            .unwrap();

        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), dev);
        assert_eq!(h.state(), DeviceState::ProdLocked);
        set_clock(&mut h);
        let r = call(&mut h, &pin_line("unlock", PIN));
        assert_eq!(error_code(&r), "ERR_BAD_PIN", "{r}");
        assert!(h.ca.is_none());

        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), prod);
        assert_eq!(h.state(), DeviceState::DevReady);
        set_clock(&mut h);
        assert_eq!(status_of(&mut h)["unlocked"], false);
        assert_eq!(call(&mut h, &sign_request("1h"))["error"], NO_SIGNER);
    }

    fn key_record(h: &mut MockHsm) -> KeyBlob {
        stored_blob(&mut h.flash)
    }

    // Breaks if a nonce or a changePin salt is reused, constant, or copied from
    // the record being replaced.
    #[test]
    fn every_rewrap_of_the_key_uses_a_fresh_nonce_and_salt() {
        let mut h = prod_device(5, false);
        let mut records = vec![key_record(&mut h)];
        unlock(&mut h);
        let same_pin = hsm_line(
            "changePin",
            &format!(r#"{{"currentPin":"{NEW_PIN}","newPin":"{NEW_PIN}"}}"#),
        );
        for line in [
            pin_line("changePin", PIN),
            same_pin,
            pin_line("generateKey", NEW_PIN),
        ] {
            let r = call(&mut h, &line);
            assert!(succeeded(&r), "{line}: {r}");
            records.push(key_record(&mut h));
        }
        for (i, a) in records.iter().enumerate() {
            for b in &records[i + 1..] {
                assert_ne!(a.aead_nonce, b.aead_nonce);
                assert_ne!(a.ciphertext, b.ciphertext);
            }
        }
        assert_ne!(records[0].salt, records[1].salt, "PIN change");
        assert_ne!(records[1].salt, records[2].salt, "same PIN again");
        // A rotated key keeps the salt its cached KEK was derived with.
        assert_eq!(records[2].salt, records[3].salt, "generateKey");
    }

    // Breaks if init or generateKey stops calling drbg.ratchet(), leaving the CA
    // scalar recomputable from the DRBG state of a locked device.
    #[test]
    fn key_generation_leaves_the_drbg_unable_to_replay_the_ca_key() {
        for prod in [true, false] {
            let mut h = boot();
            if prod {
                call(&mut h, &Cmd::InitProd.line());
            } else {
                call(&mut h, &Cmd::InitDev.line());
                call(&mut h, &Cmd::GenerateKey.line());
            }
            let blob = key_record(&mut h);

            // Replay the same draws from the same entropy, without a ratchet.
            let mut entropy = MockEntropy::new(0xC0FFEE);
            let mut replay = Drbg::new();
            replay.seed(&mut entropy).unwrap();
            replay.reseed(&mut entropy).unwrap();
            if prod {
                assert_eq!(replay.random_array::<16>(), blob.salt);
            }
            let (_, ca) = CaKey::generate(&mut replay).unwrap();
            assert_eq!(ca.public_bytes().as_slice(), blob.pubkey.as_slice());
            assert_eq!(replay.random_array::<12>(), blob.aead_nonce);
            if !prod {
                assert_eq!(replay.random_array::<16>(), blob.salt);
            }

            assert_ne!(
                h.drbg.random_array::<64>(),
                replay.random_array::<64>(),
                "prod {prod}: the DRBG still continues the stream that made the key"
            );
        }
    }

    // Breaks if the signer path or keygen proceeds on an unseeded DRBG, or
    // addEntropy marks it seeded.
    #[test]
    fn a_dead_entropy_source_blocks_keys_and_signatures_even_after_add_entropy() {
        let dead = || SwitchableEntropy {
            inner: MockEntropy::new(1),
            stuck: true,
        };
        let mut flash = enter_state(St::DevKey, &state_image(St::DevKey), false).flash;
        let mut h = Hsm::boot(dead(), MockClock::new(), &mut flash);
        call(&mut h, &set_time_line(NOW));
        for _ in 0..2 {
            let r = call(&mut h, &sign_request("1h"));
            assert_eq!(r["error"], "internal error: entropy unavailable", "{r}");
            let r = call(&mut h, &Cmd::ForceNoPin.line());
            assert_eq!(error_code(&r), "ERR_ENTROPY", "{r}");
            assert!(succeeded(&call(&mut h, &Cmd::AddEntropy.line())));
        }

        let mut h = Hsm::boot(dead(), MockClock::new(), MockFlash::new());
        call(&mut h, &Cmd::AddEntropy.line());
        let r = call(&mut h, &Cmd::InitProd.line());
        assert_eq!(error_code(&r), "ERR_ENTROPY", "{r}");
        assert_eq!(h.state(), DeviceState::Uninitialized);
    }

    /// Nonce and serial of an ed25519-subject certificate line.
    fn nonce_and_serial(cert_line: &str) -> (Vec<u8>, u64) {
        let raw = b64_decode(cert_line.split_once(' ').unwrap().1).unwrap();
        let mut r = Reader::new(&raw);
        r.read_string().unwrap();
        let nonce = r.read_string().unwrap().to_vec();
        r.read_string().unwrap();
        let serial = read_u64(&raw, &mut r);
        (nonce, serial)
    }

    // Breaks if nonce or serial becomes constant or derived from the request,
    // or the validity window stops following the device's running clock.
    #[test]
    fn two_certificates_for_one_request_differ_and_follow_the_device_clock() {
        let mut h = signing_device(St::DevKey);
        let ca_pub = ca_pub_from_line(
            public_key_of(&mut h)["hsm"]["getPublicKey"]["publicKey"]
                .as_str()
                .unwrap(),
        );
        let mut certs = Vec::new();
        for _ in 0..3 {
            let r = call(&mut h, &sign_request("1h"));
            certs.push(r["signSshKey"]["signed_key"].as_str().unwrap().to_string());
        }
        advance(&mut h, 100);
        let r = call(&mut h, &sign_request("1h"));
        let later = verify_and_decode(r["signSshKey"]["signed_key"].as_str().unwrap(), &ca_pub);
        assert_eq!(later.valid_after, (NOW + 100 - 300) as u64);
        assert_eq!(later.valid_before, (NOW + 100 + 3600) as u64);

        for (i, a) in certs.iter().enumerate() {
            for b in &certs[i + 1..] {
                let ((na, sa), (nb, sb)) = (nonce_and_serial(a), nonce_and_serial(b));
                assert_ne!(na, nb, "nonce");
                assert_ne!(sa, sb, "serial");
            }
        }
    }

    // Breaks if a handler updates the in-RAM key or lock state before checking
    // that the record write succeeded.
    #[test]
    fn a_failed_key_write_leaves_the_old_key_and_pin_in_force() {
        for (st, command) in [
            (St::DevKey, Cmd::ForceNoPin),
            (St::ProdReady, Cmd::ForceGoodPin),
            (St::ProdReady, Cmd::ChangePinGood),
            (St::ProdLocked, Cmd::ChangePinGood),
        ] {
            let ctx = format!("{command:?} in {st:?}");
            let mut h = signing_device(st);
            let status = status_of(&mut h);
            let key = public_key_of(&mut h);
            let ca_pub =
                ca_pub_from_line(key["hsm"]["getPublicKey"]["publicKey"].as_str().unwrap());
            // The newest record is in KEY_B, so the next write targets KEY_A.
            h.flash.set_silent_program_drop(Some(Region::KeyA));
            let r = call(&mut h, &command.line());
            assert_eq!(error_code(&r), "ERR_FLASH", "{ctx}: {r}");
            // The state is reread from flash, which ends an unlocked session.
            let mut want = status;
            if st == St::ProdReady {
                want["state"] = "prodLocked".into();
                want["unlocked"] = false.into();
                assert_no_live_secrets(&h, &ctx);
            }
            assert_eq!(status_of(&mut h), want, "{ctx}");
            assert_eq!(public_key_of(&mut h), key, "{ctx}");
            let s = call(&mut h, &sign_request("1h"));
            if st == St::DevKey {
                verify_and_decode(s["signSshKey"]["signed_key"].as_str().unwrap(), &ca_pub);
            } else {
                assert_eq!(s["error"], NO_SIGNER, "{ctx}: {s}");
            }

            h.flash.set_silent_program_drop(None);
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
            if st != St::DevKey {
                unlock(&mut h);
            }
            assert_eq!(public_key_of(&mut h), key, "{ctx}: after reboot");
            assert_eq!(status_of(&mut h)["unlocked"], true, "{ctx}");
        }
    }

    // Breaks if init reports success or moves to a provisioned state although
    // the key or config record did not reach flash.
    #[test]
    fn a_failed_init_write_leaves_the_device_uninitialized() {
        for (command, region) in [
            (Cmd::InitDev, Region::ConfigA),
            (Cmd::InitProd, Region::KeyA),
            (Cmd::InitProd, Region::ConfigA),
        ] {
            let ctx = format!("{command:?}, {region:?} drops writes");
            let mut h = boot();
            h.flash.set_silent_program_drop(Some(region));
            let r = call(&mut h, &command.line());
            assert_eq!(error_code(&r), "ERR_FLASH", "{ctx}: {r}");
            assert_eq!(h.state(), DeviceState::Uninitialized, "{ctx}");
            assert_no_live_secrets(&h, &ctx);

            h.flash.set_silent_program_drop(None);
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
            assert_eq!(h.state(), DeviceState::Uninitialized, "{ctx}: after reboot");
            assert!(succeeded(&call(&mut h, &command.line())), "{ctx}: retry");
        }
    }

    // ---- trusted time -------------------------------------------------------

    // Breaks if setTime sets the clock before (or despite) a failed floor store.
    #[test]
    fn a_floor_that_cannot_be_stored_leaves_the_clock_unchanged() {
        // First set ever: the anchor cannot be written.
        let mut h = boot();
        h.flash.set_silent_program_drop(Some(Region::TimeA));
        let r = call(&mut h, &set_time_line(NOW));
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        assert_eq!(status_of(&mut h)["clockSet"], false);
        h.flash.set_silent_program_drop(None);
        set_clock(&mut h);

        // First set after a reboot: the absorbed gap cannot be written.
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
        h.flash.set_silent_program_drop(Some(Region::TimeB));
        let r = call(&mut h, &set_time_line(NOW + 600));
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        assert_eq!(status_of(&mut h)["clockSet"], false);
    }

    // Breaks if a subtraction on host or stored time wraps or panics, or an
    // overflowing difference is treated as close enough.
    #[test]
    fn extreme_set_time_values_and_floors_are_refused_without_panicking() {
        let extremes = [
            i64::MIN,
            i64::MIN + 1,
            -1,
            0,
            1_699_999_999,
            i64::MAX - 1,
            i64::MAX,
        ];
        for floor in [None, Some(NOW), Some(i64::MIN), Some(i64::MAX)] {
            for recovery in [false, true] {
                let mut flash = MockFlash::new();
                if let Some(floor) = floor {
                    TimeFloor::store(&mut flash, &MockClock::new(), &mock_key(), floor, u64::MAX)
                        .unwrap();
                }
                let mut h = Hsm::boot(MockEntropy::new(1), MockClock::new(), flash);
                h.set_physical_recovery_authorized(recovery);
                for unix in extremes {
                    let r = call(&mut h, &set_time_line(unix));
                    assert_eq!(error_code(&r), "ERR_BAD_REQUEST", "{floor:?} {unix}: {r}");
                    assert!(!h.clock.is_set(), "{floor:?} {unix}");
                }
                advance(&mut h, 120);
                let r = call(&mut h, &set_time_line(NOW));
                let allowed = recovery || floor.is_none() || floor == Some(NOW);
                assert_eq!(succeeded(&r), allowed, "{floor:?} {recovery}: {r}");
                // Numbers outside i64 never reach the clock.
                for text in ["9223372036854775808", "1e300", "-1e300", "1700000000.5"] {
                    let line = hsm_line("setTime", &format!(r#"{{"unixSeconds":{text}}}"#));
                    let r = call(&mut h, &line);
                    assert!(r["error"].is_string(), "{text}: {r}");
                }
            }
        }
    }

    // ---- Audit fixes: bounded replies ----

    #[test]
    fn error_replies_do_not_echo_unbounded_input() {
        let mut h = signing_device(St::ProdReady);
        let accented = "\u{e9}".repeat(3300);
        let collision = "k".repeat(7000);
        for line in [
            sign_request(&format!("1{accented}")),
            format!(r#"{{"signSshKey":"{}"}}"#, "\u{7f}".repeat(16_000)),
            format!(r#"{{"hsm":{{"unlock":"{}"}}}}"#, "\u{7f}".repeat(16_000)),
            format!(
                r#"{{"signSshKey":{{"ssh_key":"x","key_id":"k","principals":["a"],"validity":"1h","permissions":{{"{collision}":""}},"custom_attributes":{{"{collision}":""}}}}}}"#
            ),
        ] {
            let out = h.process_line(line.as_bytes());
            assert!(
                out.len() <= 4096,
                "{} byte request, {} byte reply",
                line.len(),
                out.len()
            );
        }
    }

    // Breaks if any message that repeats request text stops cutting it at 64
    // bytes, or starts cutting short text.
    #[test]
    fn quoted_request_text_is_cut_after_64_bytes() {
        let mut h = signing_device(St::DevKey);
        let at = "n".repeat(64);
        let over = "n".repeat(65);
        for (name, shown) in [
            (at.clone(), format!(r#""{at}""#)),
            (over, format!(r#""{at}"..."#)),
        ] {
            let want = format!("unknown field {shown}");
            let r = call(&mut h, &format!(r#"{{"hsm":{{"status":{{"{name}":1}}}}}}"#));
            assert_eq!(r["hsm"]["error"]["message"], want.as_str(), "{r}");
            for variant in ["signSshKey", "loadKeySigner", "ping", "getEnclaveMetrics"] {
                let r = call(&mut h, &format!(r#"{{"{variant}":{{"{name}":1}}}}"#));
                assert_eq!(
                    r["error"],
                    format!("invalid request: {want}").as_str(),
                    "{r}"
                );
            }
        }

        // A collision between two long (but allowed) names.
        let name = "m".repeat(MAX_NAME_LEN);
        let r = call(
            &mut h,
            &sign_request("1h").replacen(
                r#""validity""#,
                &format!(
                    r#""permissions":{{"{name}":""}},"custom_attributes":{{"{name}":""}},"validity""#
                ),
                1,
            ),
        );
        let want = format!(
            "invalid request: key \"{}\"... present in both permissions and custom_attributes",
            "m".repeat(64)
        );
        assert_eq!(r["error"], want.as_str(), "{r}");
    }

    #[test]
    fn a_reply_over_the_cap_is_replaced_by_a_fixed_error() {
        let overhead = encode(&Response::error("")).len();
        let fits = Response::error("a".repeat(MAX_RESPONSE_LEN - overhead));
        assert_eq!(encode(&fits).len(), MAX_RESPONSE_LEN);
        let over = Response::error("a".repeat(MAX_RESPONSE_LEN - overhead + 1));
        assert_eq!(encode(&over), br#"{"error":"response too large"}"#);
    }

    #[test]
    fn parse_error_detail_is_cut_on_a_character_boundary() {
        assert_eq!(cut("short".into(), 256), "short");
        assert_eq!(cut("a".repeat(256), 256), "a".repeat(256));
        assert_eq!(cut("a".repeat(257), 256), "a".repeat(256));
        let accented = format!("a{}", "\u{e9}".repeat(200));
        assert_eq!(cut(accented, 256), format!("a{}", "\u{e9}".repeat(127)));
    }

    // ---- Audit fixes: an attempt is counted only when it can be checked ----

    #[test]
    fn an_unavailable_device_secret_or_key_record_costs_no_attempt() {
        // Device secret unreadable, through every PIN command reachable then.
        let image = prod_device(3, true).flash.snapshot();
        let mut flash = MockFlash::without_device_secret();
        assert!(flash.restore(&image));
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), flash);
        for command in ["unlock", "changePin", "factoryReset", "rebootBootloader"] {
            for pin in [PIN, BAD] {
                advance(&mut h, 60);
                let r = call(&mut h, &pin_line(command, pin));
                assert_eq!(error_code(&r), "ERR_FLASH", "{command}: {r}");
                let message = r["hsm"]["error"]["message"].as_str().unwrap();
                assert!(message.contains("device secret is unavailable"), "{r}");
            }
        }
        assert_eq!(attempts(&mut h), 0);
        assert_eq!(h.state(), DeviceState::StorageFault);
        assert_eq!(status_of(&mut h)["keyPresent"], false);
        assert_eq!(h.flash.snapshot(), image, "nothing was written");

        // Key record unreadable, damaged, or gone, locked and unlocked.
        type Damage = fn(&mut MockFlash);
        let faults: [(&str, &str, Damage); 4] = [
            ("read fault A", "ERR_FLASH", |f| {
                f.set_read_fault(Some(Region::KeyA))
            }),
            ("read fault B", "ERR_FLASH", |f| {
                f.set_read_fault(Some(Region::KeyB))
            }),
            ("corrupt", "ERR_FLASH", |f| {
                f.corrupt(Region::KeyA, 20, 0x00);
                f.corrupt(Region::KeyB, 20, 0x00);
            }),
            ("erased", "ERR_NO_KEY", |f| {
                f.erase(Region::KeyA).unwrap();
                f.erase(Region::KeyB).unwrap();
            }),
        ];
        for ready in [false, true] {
            for (fault, code, damage) in faults {
                let mut h = prod_device(3, true);
                if ready {
                    unlock(&mut h);
                }
                damage(&mut h.flash);
                for command in PIN_COMMANDS {
                    if command == "generateKey" && !ready {
                        continue;
                    }
                    for pin in [PIN, BAD] {
                        advance(&mut h, 60);
                        let r = call(&mut h, &pin_line(command, pin));
                        assert_eq!(error_code(&r), code, "{fault}, {command}: {r}");
                    }
                }
                assert_eq!(attempts(&mut h), 0, "{fault}, ready: {ready}");
            }
        }
    }

    #[test]
    fn a_readable_device_still_counts_every_wrong_pin() {
        let mut h = prod_device(3, false);
        h.flash.set_read_fault(Some(Region::KeyA));
        call(&mut h, &pin_line("unlock", PIN));
        h.flash.set_read_fault(None);
        let r = call(&mut h, &pin_line("unlock", BAD));
        assert_eq!(r["hsm"]["error"]["remainingAttempts"], 2, "{r}");
        assert_eq!(attempts(&mut h), 1);
        // And the count still comes first: if it cannot be written, the right
        // PIN opens nothing.
        advance(&mut h, 60);
        h.flash.set_silent_program_drop(Some(Region::PinCounter));
        let r = call(&mut h, &pin_line("unlock", PIN));
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        assert_no_live_secrets(&h, "counter write failed");
    }

    // ---- Audit fixes: the time floor ----

    #[test]
    fn a_time_floor_is_persisted_again_after_a_factory_reset_in_the_same_boot() {
        let mut h = boot();
        set_clock(&mut h);
        call(&mut h, &Cmd::InitDev.line());
        assert!(succeeded(&call(&mut h, &Cmd::ResetNoPin.line())));
        assert_eq!(status_of(&mut h)["clockSet"], false);
        assert!(h.time_floor.is_none());
        call(&mut h, &Cmd::InitDev.line());
        assert!(succeeded(&call(&mut h, &set_time_line(NOW + 60))));

        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
        let fifty_years = 50 * 365 * 24 * 3600;
        let r = call(&mut h, &set_time_line(NOW + fifty_years));
        assert_eq!(error_code(&r), "ERR_BAD_REQUEST", "{r}");
    }

    #[test]
    fn a_floor_that_cannot_be_stored_after_a_factory_reset_leaves_the_clock_unset() {
        let mut h = boot();
        set_clock(&mut h);
        call(&mut h, &Cmd::InitDev.line());
        assert!(succeeded(&call(&mut h, &Cmd::ResetNoPin.line())));
        for region in [Region::TimeA, Region::TimeB] {
            h.flash.set_silent_program_drop(Some(region));
            let r = call(&mut h, &set_time_line(NOW));
            if !succeeded(&r) {
                assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
                assert_eq!(status_of(&mut h)["clockSet"], false);
                return;
            }
        }
        panic!("neither copy is written by the first set");
    }

    #[test]
    fn a_failed_factory_reset_keeps_the_clock() {
        let mut h = boot();
        set_clock(&mut h);
        call(&mut h, &Cmd::InitDev.line());
        h.flash.set_erase_fault(true);
        let r = call(&mut h, &Cmd::ResetNoPin.line());
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        assert_eq!(status_of(&mut h)["clockSet"], true);
    }

    // A reset that erased every record but could not clear the attempt
    // counter fails with the floor gone and the clock still set: the next
    // `setTime`, not a first one, has to store a floor again.
    #[test]
    fn a_set_after_the_floor_was_lost_stores_one_again() {
        let mut h = boot();
        set_clock(&mut h);
        call(&mut h, &Cmd::InitDev.line());
        assert!(succeeded(&call(&mut h, r#"{"hsm":{"generateKey":{}}}"#)));
        let flash = BadErase {
            inner: h.flash,
            refuses: &[Region::PinCounter],
            spared: 0,
            fakes_key_erase: false,
        };
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), flash);
        let set = |h: &mut Hsm<_, MockClock, BadErase>, t| {
            call(h, &set_time_line(t))["hsm"]["setTime"]["ok"] == true
        };
        assert!(set(&mut h, NOW));
        let r = call(&mut h, &Cmd::ResetNoPin.line());
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        assert!(h.time_floor.is_none() && h.clock.is_set());
        assert!(set(&mut h, NOW + 1));
        assert!(h.time_floor.is_some());
    }

    #[test]
    fn the_clock_never_leads_the_floor_by_more_than_the_drift_bound() {
        let drift = crate::clock::MAX_DRIFT_SECS;
        let mut h = boot();
        set_clock(&mut h);
        // Spend the whole allowance.
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
        call(&mut h, &set_time_line(NOW + drift));
        // Next boot: two sets, each within the bound of the one before.
        let mut h = Hsm::boot(MockEntropy::new(3), MockClock::new(), h.flash);
        let floor = h.time_floor.unwrap().now(&h.mono);
        call(&mut h, &set_time_line(floor + drift));
        call(&mut h, &set_time_line(floor + 2 * drift));
        let now = status_of(&mut h)["unixSeconds"].as_i64().unwrap();
        let floor = h.time_floor.unwrap().now(&h.mono);
        assert!(
            now - floor <= drift,
            "clock leads the floor by {} s",
            now - floor
        );
    }

    #[test]
    fn set_time_bounds_against_the_floor_are_exact() {
        let drift = crate::clock::MAX_DRIFT_SECS;
        let mut h = boot();
        // Well above the earliest plausible time, so values below the floor
        // are refused for the drift alone.
        assert!(succeeded(&call(&mut h, &set_time_line(NOW + 1_000_000))));
        let image = h.flash.snapshot();
        let fresh = |recovery: bool| {
            let mut flash = MockFlash::new();
            assert!(flash.restore(&image));
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), flash);
            h.set_physical_recovery_authorized(recovery);
            let floor = h.time_floor.unwrap().now(&h.mono);
            (h, floor)
        };
        let set = |h: &mut MockHsm, t: i64| succeeded(&call(h, &set_time_line(t)));

        // A boot's first set: within the bound either way.
        for (offset, ok) in [
            (drift, true),
            (drift + 1, false),
            (-drift, true),
            (-drift - 1, false),
        ] {
            let (mut h, floor) = fresh(false);
            assert_eq!(set(&mut h, floor + offset), ok, "first set {offset}");
        }
        for extreme in [i64::MIN, i64::MAX] {
            let (mut h, _) = fresh(false);
            assert!(!set(&mut h, extreme), "first set {extreme}");
        }

        // Later sets: never further ahead of the floor, and still within the
        // bound of this boot's first value.
        let (mut h, floor) = fresh(false);
        assert!(set(&mut h, floor - drift));
        assert!(set(&mut h, floor));
        assert!(!set(&mut h, floor + 1), "drift from the first value");
        let (mut h, floor) = fresh(false);
        assert!(set(&mut h, floor + 1));
        assert!(set(&mut h, floor + drift));
        assert!(!set(&mut h, floor + drift + 1), "lead over the floor");
        assert!(set(&mut h, floor + 1 - drift), "behind the floor");

        // Physical recovery still re-anchors anywhere on the first set.
        let (mut h, floor) = fresh(true);
        assert!(set(&mut h, floor + 1_000_000));
        assert!(set(&mut h, floor + 1_000_000 + drift));
        assert!(!set(&mut h, floor + 1_000_000 + drift + 1));
    }

    // ---- Audit fixes: erasure and partial failure ----

    /// A flash whose KEY (and optionally CONFIG) erases go wrong.
    struct BadErase {
        inner: MockFlash,
        /// Regions whose erase returns an error and does nothing, once
        /// `spared` erases of them have gone through.
        refuses: &'static [Region],
        spared: usize,
        /// KEY erases return Ok but only destroy the record magic.
        fakes_key_erase: bool,
    }

    impl FlashStore for BadErase {
        fn read(&mut self, region: Region, buf: &mut [u8]) -> Result<(), HalError> {
            self.inner.read(region, buf)
        }
        fn erase(&mut self, region: Region) -> Result<(), HalError> {
            if self.fakes_key_erase && matches!(region, Region::KeyA | Region::KeyB) {
                let mut page = [0xFF; crate::hal::PAGE_LEN];
                page[..4].fill(0x00);
                return self.inner.program(region, 0, &page);
            }
            if self.refuses.contains(&region) {
                match self.spared.checked_sub(1) {
                    Some(left) => self.spared = left,
                    None => return Err(HalError::Flash),
                }
            }
            self.inner.erase(region)
        }
        fn program(&mut self, region: Region, offset: usize, page: &[u8]) -> Result<(), HalError> {
            self.inner.program(region, offset, page)
        }
        fn unique_id(&self) -> [u8; 8] {
            self.inner.unique_id()
        }
        fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, HalError> {
            self.inner.device_secret()
        }
    }

    #[test]
    fn a_failed_factory_reset_keeps_the_pin_attempt_counter() {
        for refuses in [
            &[Region::KeyA, Region::KeyB, Region::ConfigA, Region::ConfigB][..],
            &[Region::KeyA],
            &[Region::ConfigA],
        ] {
            let mut h = prod_device(1, false);
            call(&mut h, &pin_line("unlock", BAD));
            let flash = BadErase {
                inner: h.flash,
                refuses,
                spared: 0,
                fakes_key_erase: false,
            };
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), flash);
            h.set_physical_recovery_authorized(true);
            let r = call(&mut h, &Cmd::ResetNoPin.line());
            assert_eq!(error_code(&r), "ERR_FLASH", "{refuses:?}: {r}");
            assert_eq!(pin::count(&mut h.flash).unwrap(), 1, "{refuses:?}");
        }
    }

    // The config (mode, retry policy) and the time floor guard the key. A
    // reset that cannot erase the key leaves them in place, so the key is not
    // left behind on a device that looks blank or has forgotten the time.
    #[test]
    fn a_reset_that_cannot_erase_the_key_keeps_what_guards_it() {
        for refuses in [&[Region::KeyA][..], &[Region::KeyA, Region::KeyB]] {
            let mut h = prod_device(3, false);
            set_clock(&mut h);
            call(&mut h, &pin_line("unlock", BAD));
            let flash = BadErase {
                inner: h.flash,
                refuses,
                spared: 0,
                fakes_key_erase: false,
            };
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), flash);
            let guards = |h: &mut Hsm<_, MockClock, BadErase>| {
                [
                    Region::ConfigA,
                    Region::ConfigB,
                    Region::TimeA,
                    Region::TimeB,
                    Region::PinCounter,
                ]
                .map(|region| {
                    let mut sector = vec![0u8; crate::hal::SECTOR_LEN];
                    h.flash.read(region, &mut sector).unwrap();
                    sector
                })
            };
            let before = guards(&mut h);
            h.set_physical_recovery_authorized(true);
            let r = call(&mut h, &Cmd::ResetNoPin.line());
            assert_eq!(error_code(&r), "ERR_FLASH", "{refuses:?}: {r}");
            assert!(guards(&mut h) == before, "{refuses:?}: a guard was erased");
            assert_eq!(h.state(), DeviceState::ProdLocked, "{refuses:?}");
            assert!(h.time_floor.is_some(), "{refuses:?}");
            assert_eq!(pin::count(&mut h.flash).unwrap(), 1, "{refuses:?}");
        }
    }

    #[test]
    fn a_completed_factory_reset_restores_the_attempt_budget() {
        let mut h = prod_device(1, false);
        call(&mut h, &pin_line("unlock", BAD));
        h.set_physical_recovery_authorized(true);
        assert!(succeeded(&call(&mut h, &Cmd::ResetNoPin.line())));
        assert_eq!(pin::count(&mut h.flash).unwrap(), 0);
        assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true));
    }

    #[test]
    fn a_record_that_is_damaged_but_not_erased_is_not_reported_as_wiped() {
        let flash = BadErase {
            inner: prod_device(5, false).flash,
            refuses: &[],
            spared: 0,
            fakes_key_erase: true,
        };
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), flash);
        let r = call(&mut h, &pin_line("factoryReset", PIN));
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
    }

    /// The regions of a record pair.
    fn regions(pair: storage::AbPair) -> [Region; 2] {
        [pair.a, pair.b]
    }

    #[test]
    fn a_failed_init_leaves_no_key_behind_and_reports_what_flash_holds() {
        for line in [Cmd::InitProd.line(), Cmd::InitDev.line()] {
            for region in regions(storage::CONFIG)
                .into_iter()
                .chain(regions(storage::KEY))
            {
                let mut h = boot();
                h.flash.set_silent_program_drop(Some(region));
                let r = call(&mut h, &line);
                if succeeded(&r) {
                    continue; // init does not write this copy
                }
                assert_eq!(error_code(&r), "ERR_FLASH", "{region:?}: {r}");
                h.flash.set_silent_program_drop(None);
                let status = status_of(&mut h);
                assert_eq!(status["state"], "uninitialized", "{region:?}: {status}");
                assert_eq!(status["keyPresent"], false, "{region:?}: {status}");
                assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true));
                assert_no_live_secrets(&h, "failed init");
                let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
                assert_eq!(status_of(&mut h), {
                    let mut want = status.clone();
                    want["glitchArmed"] = false.into();
                    want
                });
                assert!(succeeded(&call(&mut h, &line)), "retry after {region:?}");
            }
        }
    }

    #[test]
    fn a_failed_init_whose_clean_up_also_fails_reports_the_key_left_behind() {
        let flash = BadErase {
            inner: {
                let mut f = MockFlash::new();
                f.set_silent_program_drop(Some(storage::CONFIG.a));
                f
            },
            refuses: &[],
            spared: 0,
            fakes_key_erase: false,
        };
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), flash);
        // The key write gets its erase; the clean-up after the config write
        // fails does not.
        h.flash.refuses = &[Region::KeyA];
        h.flash.spared = 1;
        let r = call(&mut h, &Cmd::InitProd.line());
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        let status = call(&mut h, r#"{"hsm":{"status":{}}}"#)["hsm"]["status"].clone();
        let holds_key = !matches!(
            storage::KEY
                .read_latest(&mut h.flash, &mock_key())
                .map(authentic),
            Ok(None)
        );
        assert_eq!(status["keyPresent"], holds_key, "{status}");
        assert!(holds_key, "the scenario leaves a key: {status}");
    }

    /// A flash on which KEY programs take effect but report failure.
    struct LandsButFails {
        inner: MockFlash,
        armed: bool,
    }

    impl FlashStore for LandsButFails {
        fn read(&mut self, region: Region, buf: &mut [u8]) -> Result<(), HalError> {
            self.inner.read(region, buf)
        }
        fn erase(&mut self, region: Region) -> Result<(), HalError> {
            self.inner.erase(region)
        }
        fn program(&mut self, region: Region, offset: usize, page: &[u8]) -> Result<(), HalError> {
            self.inner.program(region, offset, page)?;
            if self.armed && matches!(region, Region::KeyA | Region::KeyB) {
                return Err(HalError::Flash);
            }
            Ok(())
        }
        fn unique_id(&self) -> [u8; 8] {
            self.inner.unique_id()
        }
        fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, HalError> {
            self.inner.device_secret()
        }
    }

    fn lands_but_fails(h: MockHsm) -> Hsm<MockEntropy, MockClock, LandsButFails> {
        let flash = LandsButFails {
            inner: h.flash,
            armed: false,
        };
        Hsm::boot(MockEntropy::new(2), MockClock::new(), flash)
    }

    #[test]
    fn a_key_write_that_landed_despite_its_error_is_reflected_at_once() {
        // changePin: the new PIN is the one in force, and the reply that
        // failed does not leave the old session open.
        let mut h = lands_but_fails(prod_device(5, false));
        assert!(succeeded(&call(&mut h, &pin_line("unlock", PIN))));
        h.flash.armed = true;
        let r = call(&mut h, &pin_line("changePin", PIN));
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        assert_eq!(h.state(), DeviceState::ProdLocked);
        assert!(h.ca.is_none() && h.wrap_kek.is_none());
        let r = call(&mut h, &pin_line("unlock", NEW_PIN));
        assert!(succeeded(&r), "{r}");

        // generateKey: the public key reported is the one stored.
        let mut h = lands_but_fails(signing_device(St::DevKey));
        let key = |h: &mut Hsm<_, MockClock, LandsButFails>| {
            call(h, r#"{"hsm":{"getPublicKey":{}}}"#)["hsm"]["getPublicKey"]["publicKey"].clone()
        };
        let old = key(&mut h);
        h.flash.armed = true;
        let r = call(&mut h, &Cmd::ForceNoPin.line());
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        let now = key(&mut h);
        assert_ne!(now, old, "the new key is in flash");
        let flash = h.flash.inner.snapshot();
        let mut booted = MockFlash::new();
        assert!(booted.restore(&flash));
        let mut h = Hsm::boot(MockEntropy::new(3), MockClock::new(), booted);
        assert_eq!(
            public_key_of(&mut h)["hsm"]["getPublicKey"]["publicKey"],
            now
        );

        // init: the key that landed is removed again.
        let mut h = lands_but_fails(boot());
        h.flash.armed = true;
        let r = call(&mut h, &Cmd::InitProd.line());
        assert_eq!(error_code(&r), "ERR_FLASH", "{r}");
        assert_eq!(h.state(), DeviceState::Uninitialized);
        assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true));
    }

    // ---- Audit fixes: rebootBootloader leaves nothing secret in RAM ----

    #[test]
    fn an_accepted_dev_mode_reboot_leaves_no_live_key() {
        let mut h = signing_device(St::DevKey);
        let r = call(&mut h, &Cmd::RebootNoPin.line());
        assert!(succeeded(&r), "{r}");
        assert!(h.take_reboot_requested());
        assert_no_live_secrets(&h, "after the reboot was accepted");
        assert!(!h.drbg.is_seeded());

        // Once the firmware has taken the request, a transport reset brings
        // nothing back: the signer stays gone until the device restarts.
        h.relock_on_transport_reset();
        let key = public_key_of(&mut h);
        let r = call(&mut h, &Cmd::ForceNoPin.line());
        assert_eq!(error_code(&r), "ERR_LOCKED", "{r}");
        assert_eq!(public_key_of(&mut h), key);
        assert_eq!(call(&mut h, &sign_request("1h"))["error"], NO_SIGNER);
        assert_eq!(
            call(&mut h, r#"{"ping":{}}"#)["pong"]["signerLoaded"],
            false
        );
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
        set_clock(&mut h);
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());
    }

    // A reboot that a transport reset cancels leaves the device as a boot
    // would: a dev device signs again, a production one is locked.
    #[test]
    fn a_cancelled_reboot_returns_the_device_to_its_boot_state() {
        let mut h = signing_device(St::DevKey);
        assert!(succeeded(&call(&mut h, &Cmd::RebootNoPin.line())));
        assert_no_live_secrets(&h, "reboot pending");
        h.relock_on_transport_reset();
        assert!(!h.take_reboot_requested());
        assert_eq!(h.state(), DeviceState::DevReady);
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());

        let mut h = signing_device(St::ProdReady);
        assert!(succeeded(&call(&mut h, &pin_line("rebootBootloader", PIN))));
        h.relock_on_transport_reset();
        assert!(!h.take_reboot_requested());
        assert_eq!(h.state(), DeviceState::ProdLocked);
        assert_no_live_secrets(&h, "cancelled production reboot");
        assert_eq!(call(&mut h, &sign_request("1h"))["error"], NO_SIGNER);
        unlock(&mut h);
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());

        // A recovery boot still has no signer afterwards.
        let mut h = signing_device(St::DevKey);
        h.set_physical_recovery_authorized(true);
        assert!(succeeded(&call(&mut h, &Cmd::RebootNoPin.line())));
        h.relock_on_transport_reset();
        assert_eq!(call(&mut h, &sign_request("1h"))["error"], NO_SIGNER);
    }

    #[test]
    fn a_refused_reboot_keeps_the_session() {
        let mut h = signing_device(St::ProdReady);
        let r = call(&mut h, &pin_line("rebootBootloader", BAD));
        assert_eq!(error_code(&r), "ERR_BAD_PIN", "{r}");
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());
    }

    // ---- Audit fixes: a recovery boot is for recovery only ----

    #[test]
    fn status_reports_a_recovery_boot() {
        let mut h = boot();
        assert_eq!(status_of(&mut h)["physicalRecovery"], false);
        h.set_physical_recovery_authorized(true);
        assert_eq!(status_of(&mut h)["physicalRecovery"], true);
    }

    #[test]
    fn a_recovery_boot_refuses_unlock_without_spending_an_attempt() {
        let mut h = prod_device(3, true);
        call(&mut h, &pin_line("unlock", BAD));
        h.set_physical_recovery_authorized(true);
        for pin in [PIN, BAD, "", "x"] {
            let r = call(&mut h, &pin_line("unlock", pin));
            assert_eq!(error_code(&r), "ERR_RECOVERY_BOOT", "{pin:?}: {r}");
            assert_eq!(
                r["hsm"]["error"]["message"],
                "physical recovery boot: remove the strap and reset before unlocking"
            );
        }
        assert_eq!(attempts(&mut h), 1);
        assert_no_live_secrets(&h, "recovery boot");
    }

    #[test]
    fn latching_recovery_drops_an_unlocked_session() {
        let mut h = signing_device(St::ProdReady);
        h.set_physical_recovery_authorized(true);
        assert_eq!(h.state(), DeviceState::ProdLocked);
        assert_no_live_secrets(&h, "recovery latched");
        assert_eq!(call(&mut h, &sign_request("1h"))["error"], NO_SIGNER);
    }

    #[test]
    fn a_recovery_boot_never_loads_a_dev_signer() {
        let mut h = signing_device(St::DevKey);
        h.set_physical_recovery_authorized(true);
        let no_signer = |h: &mut MockHsm| {
            assert!(h.ca.is_none());
            assert_eq!(call(h, &sign_request("1h"))["error"], NO_SIGNER);
            assert_eq!(call(h, r#"{"loadKeySigner":{}}"#)["error"], NO_SIGNER);
            assert_eq!(call(h, r#"{"ping":{}}"#)["pong"]["signerLoaded"], false);
        };
        no_signer(&mut h);

        // Replacing the key, or starting over, stores a key and loads nothing.
        let old = public_key_of(&mut h);
        assert!(succeeded(&call(&mut h, &Cmd::ForceNoPin.line())));
        assert_ne!(public_key_of(&mut h), old);
        no_signer(&mut h);
        assert!(succeeded(&call(&mut h, &Cmd::ResetNoPin.line())));
        assert!(succeeded(&call(&mut h, &Cmd::InitDev.line())));
        assert!(succeeded(&call(&mut h, r#"{"hsm":{"generateKey":{}}}"#)));
        set_clock(&mut h);
        no_signer(&mut h);

        // A boot without the strap signs with what was stored.
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), h.flash);
        set_clock(&mut h);
        assert!(call(&mut h, &sign_request("1h"))["signSshKey"].is_object());
    }

    // ---- Audit fixes: a PIN is checked wherever it is sent ----

    #[test]
    fn unlock_in_prod_ready_does_not_accept_a_wrong_pin() {
        let mut h = prod_device(3, true);
        unlock(&mut h);
        let r = call(&mut h, &pin_line("unlock", BAD));
        assert_eq!(error_code(&r), "ERR_BAD_PIN", "{r}");
        assert_eq!(r["hsm"]["error"]["remainingAttempts"], 2, "{r}");
        assert_eq!(attempts(&mut h), 1);
        // The session it was sent into goes on, and the right PIN clears the
        // count as anywhere else.
        assert_eq!(h.state(), DeviceState::ProdReady);
        advance(&mut h, 60);
        unlock(&mut h);
        assert_eq!(attempts(&mut h), 0);

        // Spending the budget from prodReady locks the device out.
        for _ in 0..3 {
            advance(&mut h, 60);
            call(&mut h, &pin_line("unlock", BAD));
        }
        assert_eq!(h.state(), DeviceState::LockedOut);
        assert_no_live_secrets(&h, "lockout from prodReady");
        assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true));
    }

    #[test]
    fn status_does_not_report_a_budget_it_cannot_read() {
        let mut h = prod_device(5, false);
        call(&mut h, &pin_line("unlock", BAD));
        assert_eq!(status_of(&mut h)["retryRemaining"], 4);
        h.flash.set_read_fault(Some(Region::PinCounter));
        let s = status_of(&mut h);
        assert!(s.get("retryRemaining").is_none(), "{s}");
    }

    // ---- Audit fixes: nothing in a request body is silently dropped ----

    #[test]
    fn unknown_keys_inside_a_request_or_command_are_refused_without_effect() {
        let mut h = signing_device(St::DevKey);
        let line = sign_request("1h").replacen(
            r#""validity""#,
            r#""criticalOptions":{"force-command":"/bin/true"},"validity""#,
            1,
        );
        let r = call(&mut h, &line);
        assert!(
            r.get("signSshKey").is_none(),
            "signed without the restriction: {r}"
        );
        assert_eq!(
            r["error"],
            r#"invalid request: unknown field "criticalOptions""#
        );

        let mut h = boot();
        let r = call(
            &mut h,
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw","max_retries":1}}}"#,
        );
        assert_eq!(error_code(&r), "ERR_BAD_REQUEST", "{r}");
        assert_eq!(h.state(), DeviceState::Uninitialized);

        let mut h = prod_device(5, false);
        let r = call(&mut h, r#"{"hsm":{"unlock":{"PIN":"hunter2pw"}}}"#);
        assert_eq!(r["hsm"]["error"]["message"], r#"unknown field "PIN""#);
        assert_eq!(attempts(&mut h), 0, "a misspelt key spent an attempt");
    }

    #[test]
    fn every_command_and_variant_body_refuses_an_unknown_key() {
        let mut h = signing_device(St::DevKey);
        let flash = h.flash.snapshot();
        for command in [
            "init",
            "generateKey",
            "getPublicKey",
            "unlock",
            "lock",
            "setTime",
            "status",
            "changePin",
            "addEntropy",
            "selfTest",
            "factoryReset",
            "rebootBootloader",
        ] {
            // Alone, and beside fields that would otherwise be acted on.
            for body in [
                r#"{"zzz":0}"#,
                r#"{"confirm":"ERASE","zzz":{"a":[1]}}"#,
                r#"{"":null}"#,
            ] {
                let r = call(&mut h, &hsm_line(command, body));
                assert_eq!(error_code(&r), "ERR_BAD_REQUEST", "{command} {body}: {r}");
                let message = r["hsm"]["error"]["message"].as_str().unwrap();
                assert!(message.starts_with("unknown field "), "{r}");
            }
        }
        for variant in ["signSshKey", "loadKeySigner", "ping", "getEnclaveMetrics"] {
            let r = call(&mut h, &format!(r#"{{"{variant}":{{"zzz":0}}}}"#));
            assert_eq!(r["error"], r#"invalid request: unknown field "zzz""#, "{r}");
        }
        assert!(h.flash.snapshot() == flash, "a refused request wrote flash");
        assert!(!h.take_reboot_requested());
        assert_eq!(h.state(), DeviceState::DevReady);
    }

    // Nothing is skipped at any level: a key beside the variants or beside
    // the commands is as much a mistake as one inside a body. What cerberus
    // sends is still accepted.
    #[test]
    fn keys_outside_a_body_are_refused_too() {
        let mut h = signing_device(St::DevKey);
        let flash = h.flash.snapshot();
        for line in [
            r#"{"zzz":2,"hsm":{"status":{}}}"#,
            r#"{"hsm":{"status":{}},"zzz":2}"#,
            r#"{"ping":{},"Ping":{}}"#,
            r#"{"HSM":{"lock":{}}}"#,
            r#"{"zzz":2}"#,
        ] {
            let r = call(&mut h, line);
            let message = r["error"].as_str().unwrap_or_default();
            assert!(
                message.starts_with("invalid request: unknown field "),
                "{line}: {r}"
            );
        }
        for line in [
            r#"{"hsm":{"status":{},"zzz":1}}"#,
            r#"{"hsm":{"zzz":1}}"#,
            r#"{"hsm":{"lock":{},"Lock":{}}}"#,
            // A command's own field, one level too high.
            r#"{"hsm":{"init":{"mode":"prod","pin":"hunter2pw"},"wipeOnLockout":true}}"#,
            r#"{"hsm":{"factoryReset":{},"confirm":"ERASE"}}"#,
            r#"{"hsm":{"generateKey":{},"force":true}}"#,
        ] {
            let r = call(&mut h, line);
            assert_eq!(error_code(&r), "ERR_BAD_REQUEST", "{line}: {r}");
            let message = r["hsm"]["error"]["message"].as_str().unwrap();
            assert!(message.starts_with("unknown field "), "{line}: {r}");
        }
        assert!(h.flash.snapshot() == flash, "a refused request wrote flash");
        assert_eq!(h.state(), DeviceState::DevReady);

        let r = call(
            &mut h,
            r#"{"loadKeySigner":{"credentials":{"AccessKeyId":"a","SecretAccessKey":"b","Token":"c"}}}"#,
        );
        assert!(r["loadKeySigner"].is_object(), "{r}");
        let full = sign_request("1h").replacen(
            r#""validity""#,
            r#""permissions":{},"custom_attributes":{},"critical_options":{},"validity""#,
            1,
        );
        assert!(call(&mut h, &full)["signSshKey"].is_object());
    }

    // ---- Audit fixes: a replaced key record does not come back --------------

    fn power_on(flash: MockFlash) -> MockHsm {
        Hsm::boot(MockEntropy::new(2), MockClock::new(), flash)
    }

    fn flash_from(image: &[u8]) -> MockFlash {
        let mut flash = MockFlash::new();
        assert!(flash.restore(image));
        flash
    }

    fn stored_key(flash: &mut MockFlash) -> Option<Vec<u8>> {
        storage::KEY
            .read_latest(flash, &mock_key())
            .map(authentic)
            .unwrap()
    }

    fn assert_key_mirrored(flash: &mut MockFlash, ctx: &str) {
        assert_eq!(
            storage::KEY.is_mirrored(flash, &mock_key()),
            Ok(true),
            "{ctx}"
        );
    }

    /// The image with each copy of the key record erased, then damaged.
    fn with_a_copy_lost(image: &[u8]) -> Vec<(String, MockFlash)> {
        let mut out = Vec::new();
        for region in [Region::KeyA, Region::KeyB] {
            let mut flash = flash_from(image);
            flash.erase(region).unwrap();
            out.push((format!("{region:?} erased"), flash));
            let mut flash = flash_from(image);
            let byte = flash.peek(region, 40);
            flash.corrupt(region, 40, byte ^ 1);
            out.push((format!("{region:?} damaged"), flash));
        }
        out
    }

    /// Every command that writes the key record.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum KeyWrite {
        ChangePinUnlocked,
        ChangePinLocked,
        RotateProd,
        RotateDev,
        /// Over a key record left behind without a config.
        InitProd,
    }

    const KEY_WRITES: [KeyWrite; 5] = [
        KeyWrite::ChangePinUnlocked,
        KeyWrite::ChangePinLocked,
        KeyWrite::RotateProd,
        KeyWrite::RotateDev,
        KeyWrite::InitProd,
    ];

    impl KeyWrite {
        /// The flash the command starts from.
        fn image(self) -> Vec<u8> {
            match self {
                KeyWrite::RotateDev => {
                    let mut h = boot();
                    assert!(succeeded(&call(&mut h, &Cmd::InitDev.line())));
                    assert!(succeeded(&call(&mut h, r#"{"hsm":{"generateKey":{}}}"#)));
                    h.flash.snapshot()
                }
                KeyWrite::InitProd => {
                    let mut h = Hsm::boot(MockEntropy::new(9), MockClock::new(), MockFlash::new());
                    let r = call(&mut h, &Cmd::InitProd.line());
                    assert!(succeeded(&r), "{r}");
                    let mut flash = h.flash;
                    flash.erase(Region::ConfigA).unwrap();
                    flash.erase(Region::ConfigB).unwrap();
                    flash.snapshot()
                }
                _ => prod_device(5, false).flash.snapshot(),
            }
        }

        /// A device on `flash` ready to take the command.
        fn device(self, flash: MockFlash) -> MockHsm {
            let mut h = power_on(flash);
            if matches!(self, KeyWrite::ChangePinUnlocked | KeyWrite::RotateProd) {
                unlock(&mut h);
            }
            h
        }

        fn line(self) -> String {
            match self {
                KeyWrite::ChangePinUnlocked | KeyWrite::ChangePinLocked => {
                    pin_line("changePin", PIN)
                }
                KeyWrite::RotateProd => pin_line("generateKey", PIN),
                KeyWrite::RotateDev => r#"{"hsm":{"generateKey":{"force":true}}}"#.into(),
                KeyWrite::InitProd => Cmd::InitProd.line(),
            }
        }

        fn changes_pin(self) -> bool {
            matches!(
                self,
                KeyWrite::ChangePinUnlocked | KeyWrite::ChangePinLocked
            )
        }

        /// The starting image, the record in it and the record the command
        /// writes, with the erases, programs and reads it takes.
        fn dry_run(self) -> (Vec<u8>, Vec<u8>, Vec<u8>, usize, usize) {
            let image = self.image();
            let old = stored_key(&mut flash_from(&image)).unwrap();
            let mut h = self.device(flash_from(&image));
            let (writes, reads) = (h.flash.write_ops(), h.flash.read_ops());
            let r = call(&mut h, &self.line());
            assert!(succeeded(&r), "{self:?}: {r}");
            let writes = h.flash.write_ops() - writes;
            let reads = h.flash.read_ops() - reads;
            let new = stored_key(&mut h.flash).unwrap();
            assert_ne!(old, new, "{self:?}");
            (image, old, new, writes, reads)
        }
    }

    /// Boot `flash`, and require that it serves `record` in full: its public key
    /// and, in production, the PIN that goes with it and no other.
    fn assert_serves(flash: MockFlash, record: &[u8], new_pin: bool, ctx: &str) {
        let mut h = power_on(flash);
        assert_key_mirrored(&mut h.flash, ctx);
        assert_eq!(stored_key(&mut h.flash).as_deref(), Some(record), "{ctx}");
        let kb = KeyBlob::from_bytes(record).unwrap();
        let line = public_key_of(&mut h)["hsm"]["getPublicKey"]["publicKey"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(ca_pub_from_line(&line).as_slice(), kb.pubkey, "{ctx}");
        if kb.wrap_type != WrapType::PinKek {
            assert_eq!(h.state(), DeviceState::DevReady, "{ctx}");
            assert!(h.ca.is_some(), "{ctx}");
            return;
        }
        assert_eq!(h.state(), DeviceState::ProdLocked, "{ctx}");
        let (good, bad) = if new_pin {
            (NEW_PIN, PIN)
        } else {
            (PIN, NEW_PIN)
        };
        advance(&mut h, 60);
        let r = call(&mut h, &pin_line("unlock", bad));
        assert_eq!(error_code(&r), "ERR_BAD_PIN", "{ctx}: {r}");
        assert!(attempts(&mut h) >= 1, "{ctx}: a wrong PIN costs an attempt");
        advance(&mut h, 60);
        let r = call(&mut h, &pin_line("unlock", good));
        assert!(succeeded(&r), "{ctx}: {r}");
    }

    #[test]
    fn a_superseded_key_record_cannot_be_brought_back() {
        for case in KEY_WRITES {
            let (image, _, new, _, _) = case.dry_run();
            let mut h = case.device(flash_from(&image));
            assert!(succeeded(&call(&mut h, &case.line())), "{case:?}");
            assert_key_mirrored(&mut h.flash, &format!("{case:?}"));
            for (lost, flash) in with_a_copy_lost(&h.flash.snapshot()) {
                let ctx = format!("{case:?}, {lost}");
                assert_serves(flash, &new, case.changes_pin(), &ctx);
            }
        }
    }

    // A power cut at any erase or program of a key-writing command.
    #[test]
    fn a_key_write_cut_at_any_point_leaves_the_old_state_or_the_new_one() {
        for case in KEY_WRITES {
            let (image, old, new, writes, _) = case.dry_run();
            let (mut kept_old, mut took_new) = (false, false);
            for cut in 0..writes {
                let ctx = format!("{case:?} cut at {cut} of {writes}");
                let mut h = case.device(flash_from(&image));
                h.flash.fail_write_after(cut, true);
                let r = call(&mut h, &case.line());
                let mut flash = h.flash;
                flash.clear_op_faults();
                if succeeded(&r) {
                    assert_key_mirrored(&mut flash, &ctx);
                    assert_eq!(stored_key(&mut flash).as_ref(), Some(&new), "{ctx}");
                }

                if case == KeyWrite::InitProd {
                    let mut h = power_on(flash);
                    match h.state() {
                        DeviceState::ProdLocked => {
                            assert_serves(h.flash, &new, false, &ctx);
                        }
                        // A torn first config write, with no older config.
                        DeviceState::StorageFault => {
                            assert_eq!(
                                storage::CONFIG
                                    .read_latest(&mut h.flash, &mock_key())
                                    .map(authentic),
                                Ok(None),
                                "{ctx}"
                            )
                        }
                        state => {
                            assert_eq!(state, DeviceState::Uninitialized, "{ctx}");
                            let r = call(&mut h, &case.line());
                            assert!(succeeded(&r), "{ctx}: {r}");
                            assert_key_mirrored(&mut h.flash, &ctx);
                        }
                    }
                    continue;
                }

                // The boot repairs the pair, to one record or the other.
                let mut h = power_on(flash);
                let now = stored_key(&mut h.flash).expect("never without a key");
                assert!(now == old || now == new, "{ctx}");
                kept_old |= now == old;
                took_new |= now == new;
                let new_pin = case.changes_pin() && now == new;
                assert_serves(flash_from(&h.flash.snapshot()), &now, new_pin, &ctx);
                // And the command can be run again with the PIN now in force.
                let mut h = case.device_with_pin(h.flash, new_pin);
                let pin = if new_pin { NEW_PIN } else { PIN };
                let line = match case {
                    KeyWrite::RotateDev => case.line(),
                    KeyWrite::RotateProd => pin_line("generateKey", pin),
                    _ => pin_line("changePin", pin),
                };
                advance(&mut h, 60);
                let r = call(&mut h, &line);
                assert!(succeeded(&r), "{ctx}: {r}");
                assert_key_mirrored(&mut h.flash, &ctx);
            }
            if case != KeyWrite::InitProd {
                assert!(kept_old && took_new, "{case:?}");
            }
        }
    }

    // One failing erase or program, the device staying up.
    #[test]
    fn a_single_flash_fault_during_a_key_write_is_never_a_clean_success_over_an_old_copy() {
        for case in KEY_WRITES {
            let (image, old, new, writes, _) = case.dry_run();
            let mut messages = Vec::new();
            for fail in 0..writes {
                let ctx = format!("{case:?} failing {fail} of {writes}");
                let mut h = case.device(flash_from(&image));
                h.flash.fail_write_after(fail, false);
                let r = call(&mut h, &case.line());
                if succeeded(&r) {
                    assert_key_mirrored(&mut h.flash, &ctx);
                    assert_eq!(stored_key(&mut h.flash).as_ref(), Some(&new), "{ctx}");
                    continue;
                }
                assert_eq!(error_code(&r), "ERR_FLASH", "{ctx}: {r}");
                let message = r["hsm"]["error"]["message"].as_str().unwrap().to_string();
                if message == "counter write failed" {
                    // Stopped at the PIN check: nothing was written.
                    assert_eq!(stored_key(&mut h.flash).as_ref(), Some(&old), "{ctx}");
                    continue;
                }
                assert_no_live_secrets_if_prod(&h, &ctx);
                if case == KeyWrite::InitProd {
                    assert_eq!(h.state(), DeviceState::Uninitialized, "{ctx}");
                    assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true), "{ctx}");
                } else {
                    // The reload after the failure has already repaired the pair.
                    assert_key_mirrored(&mut h.flash, &ctx);
                    let now = stored_key(&mut h.flash).unwrap();
                    assert!(now == old || now == new, "{ctx}");
                    if message.contains("in force") {
                        assert_eq!(now, new, "{ctx}");
                    }
                }
                messages.push(message);
            }
            assert!(
                messages.iter().any(|m| m == "failed to write key"),
                "{case:?}"
            );
            let in_force = messages.iter().any(|m| m.contains("is in force"));
            assert_eq!(
                in_force,
                case != KeyWrite::InitProd,
                "{case:?}: {messages:?}"
            );
        }
    }

    // One failing read, which is how a read-back fails.
    #[test]
    fn a_single_read_fault_during_a_key_write_never_overstates_the_outcome() {
        for case in KEY_WRITES {
            let (image, old, new, _, reads) = case.dry_run();
            for fail in 0..reads {
                let ctx = format!("{case:?} failing read {fail} of {reads}");
                let mut h = case.device(flash_from(&image));
                h.flash.fail_read_after(fail);
                let r = call(&mut h, &case.line());
                let mut flash = h.flash;
                flash.clear_op_faults();
                if succeeded(&r) {
                    assert_key_mirrored(&mut flash, &ctx);
                    assert_eq!(stored_key(&mut flash).as_ref(), Some(&new), "{ctx}");
                }
                let mut h = power_on(flash);
                if case == KeyWrite::InitProd && h.state() == DeviceState::Uninitialized {
                    continue;
                }
                assert_key_mirrored(&mut h.flash, &ctx);
                let now = stored_key(&mut h.flash).expect("never without a key");
                assert!(now == old || now == new, "{ctx}");
                if r["hsm"]["error"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("in force"))
                {
                    assert_eq!(now, new, "{ctx}");
                }
            }
        }
    }

    // The second copy cannot be erased: the old record really does remain.
    #[test]
    fn an_old_copy_that_cannot_be_replaced_is_reported_until_it_is() {
        for case in KEY_WRITES {
            if case == KeyWrite::InitProd {
                continue;
            }
            let (image, old, new, writes, _) = case.dry_run();
            let (mut h, r) = (0..writes)
                .find_map(|cut| {
                    let mut h = case.device(flash_from(&image));
                    h.flash.fail_write_after(cut, true);
                    let r = call(&mut h, &case.line());
                    let message = r["hsm"]["error"]["message"].as_str()?;
                    message.contains("in force").then_some((h, r))
                })
                .expect("a cut after the new record is stored");
            assert_eq!(error_code(&r), "ERR_FLASH", "{case:?}: {r}");
            assert_eq!(stored_key(&mut h.flash).as_ref(), Some(&new));
            assert_eq!(
                storage::KEY.is_mirrored(&mut h.flash, &mock_key()),
                Ok(false)
            );
            let old_still_there = [Region::KeyA, Region::KeyB].into_iter().any(|region| {
                let mut c = flash_from(&h.flash.snapshot());
                c.erase(region).unwrap();
                stored_key(&mut c).as_ref() == Some(&old)
            });
            assert!(old_still_there, "{case:?}");
            let test = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
            assert_eq!(
                test["hsm"]["selfTest"]["tests"]["flashCrc"], "fail",
                "{test}"
            );

            let mut flash = h.flash;
            flash.clear_op_faults();
            let mut h = power_on(flash);
            let test = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
            assert_eq!(test["hsm"]["selfTest"]["ok"], true, "{case:?}: {test}");
            for (lost, flash) in with_a_copy_lost(&h.flash.snapshot()) {
                assert_serves(flash, &new, case.changes_pin(), &format!("{case:?} {lost}"));
            }
        }
    }

    // ---- healing at boot ----------------------------------------------------

    /// Devices holding a key, in each state a boot can find one in.
    fn devices_with_a_key() -> Vec<(&'static str, Vec<u8>, DeviceState)> {
        let prod = prod_device(5, false).flash.snapshot();
        let mut failed = power_on(flash_from(&prod));
        call(&mut failed, &pin_line("unlock", BAD));
        let mut locked_out = prod_device(1, false);
        call(&mut locked_out, &pin_line("unlock", BAD));
        vec![
            ("dev", KeyWrite::RotateDev.image(), DeviceState::DevReady),
            ("prod", prod, DeviceState::ProdLocked),
            (
                "prod after a wrong PIN",
                failed.flash.snapshot(),
                DeviceState::ProdLocked,
            ),
            (
                "locked out, not wiped",
                locked_out.flash.snapshot(),
                DeviceState::LockedOut,
            ),
            (
                "orphan key",
                KeyWrite::InitProd.image(),
                DeviceState::Uninitialized,
            ),
        ]
    }

    #[test]
    fn boot_gives_a_single_copy_key_a_second_one() {
        for (name, image, state) in devices_with_a_key() {
            let record = stored_key(&mut flash_from(&image)).unwrap();
            for (lost, mut flash) in with_a_copy_lost(&image) {
                let ctx = format!("{name}, {lost}");
                let spent = pin::count(&mut flash).unwrap();
                let mut h = power_on(flash);
                assert_eq!(h.state(), state, "{ctx}");
                assert_key_mirrored(&mut h.flash, &ctx);
                assert_eq!(stored_key(&mut h.flash).as_ref(), Some(&record), "{ctx}");
                assert_eq!(attempts(&mut h), spent, "{ctx}");
            }
        }
    }

    #[test]
    fn boot_replaces_an_older_key_record_left_by_earlier_firmware() {
        let (image, old, new, _, _) = KeyWrite::ChangePinLocked.dry_run();
        // Earlier firmware wrote one copy, over an older record in the other.
        let mut flash = flash_from(&image);
        storage::KEY.write(&mut flash, &mock_key(), &new).unwrap();
        assert_ne!(old, new);
        let h = power_on(flash);
        for (lost, flash) in with_a_copy_lost(&h.flash.snapshot()) {
            assert_serves(flash, &new, true, &lost);
        }
    }

    #[test]
    fn a_failed_repair_neither_stops_the_boot_nor_changes_the_key() {
        type Fault = fn(&mut MockFlash, Region);
        let faults: [(&str, Fault); 2] = [
            ("erase fails", |f, _| f.set_erase_fault(true)),
            ("program is dropped", |f, r| {
                f.set_silent_program_drop(Some(r))
            }),
        ];
        let image = prod_device(5, false).flash.snapshot();
        let record = stored_key(&mut flash_from(&image)).unwrap();
        for (name, fault) in faults {
            // KEY_B holds the newest record; KEY_A is the one to repair.
            let mut flash = flash_from(&image);
            flash.corrupt(Region::KeyA, 40, 0x00);
            fault(&mut flash, Region::KeyA);
            let mut h = power_on(flash);
            assert_eq!(h.state(), DeviceState::ProdLocked, "{name}");
            assert_eq!(stored_key(&mut h.flash).as_ref(), Some(&record), "{name}");
            let test = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
            assert_eq!(
                test["hsm"]["selfTest"]["tests"]["flashCrc"], "fail",
                "{name}: {test}"
            );
            let mut flash = h.flash;
            flash.set_erase_fault(false);
            flash.set_silent_program_drop(None);
            let mut h = power_on(flash);
            assert_key_mirrored(&mut h.flash, name);
            let test = call(&mut h, r#"{"hsm":{"selfTest":{}}}"#);
            assert_eq!(test["hsm"]["selfTest"]["ok"], true, "{name}: {test}");
        }
    }

    #[test]
    fn boot_repairs_the_key_without_config_or_attempt_counter() {
        let mut image = prod_device(5, false).flash;
        image.erase(Region::KeyA).unwrap();
        let image = image.snapshot();
        let record = stored_key(&mut flash_from(&image)).unwrap();
        for region in [Region::ConfigA, Region::PinCounter] {
            let mut flash = flash_from(&image);
            flash.set_read_fault(Some(region));
            let mut h = power_on(flash);
            assert_eq!(h.state(), DeviceState::StorageFault, "{region:?}");
            assert_key_mirrored(&mut h.flash, &format!("{region:?}"));
            assert_eq!(stored_key(&mut h.flash).as_ref(), Some(&record));
        }
        // With a key copy unreadable nothing is written.
        for region in [Region::KeyA, Region::KeyB] {
            let mut flash = flash_from(&image);
            flash.set_read_fault(Some(region));
            let h = power_on(flash);
            assert_eq!(h.state(), DeviceState::StorageFault, "{region:?}");
            assert_eq!(h.flash.write_ops(), 0, "{region:?}");
        }
    }

    /// A flash in which one sector can no longer be erased.
    struct StuckSector {
        inner: MockFlash,
        stuck: Region,
    }

    impl FlashStore for StuckSector {
        fn read(&mut self, region: Region, buf: &mut [u8]) -> Result<(), HalError> {
            self.inner.read(region, buf)
        }
        fn erase(&mut self, region: Region) -> Result<(), HalError> {
            if region == self.stuck {
                return Err(HalError::Flash);
            }
            self.inner.erase(region)
        }
        fn program(&mut self, region: Region, offset: usize, page: &[u8]) -> Result<(), HalError> {
            self.inner.program(region, offset, page)
        }
        fn unique_id(&self) -> [u8; 8] {
            self.inner.unique_id()
        }
        fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, HalError> {
            self.inner.device_secret()
        }
    }

    #[test]
    fn a_key_due_to_be_wiped_is_not_copied() {
        let mut flash = prod_device(1, true).flash;
        assert_eq!(pin::tick(&mut flash).unwrap(), 1);
        for (stuck, other) in [(Region::KeyA, Region::KeyB), (Region::KeyB, Region::KeyA)] {
            let stuck_flash = StuckSector {
                inner: flash_from(&flash.snapshot()),
                stuck,
            };
            let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), stuck_flash);
            assert_eq!(h.state(), DeviceState::LockedOut, "{stuck:?}");
            let mut sector = [0u8; crate::hal::SECTOR_LEN];
            h.flash.read(other, &mut sector).unwrap();
            assert!(sector.iter().all(|&b| b == 0xFF), "{stuck:?}");
        }
    }

    #[test]
    fn wiping_and_resetting_leave_no_key_copy_behind() {
        // The last wrong PIN, after the key was replaced.
        let mut h = prod_device(2, true);
        assert!(succeeded(&call(&mut h, &pin_line("changePin", PIN))));
        for _ in 0..2 {
            advance(&mut h, 60);
            call(&mut h, &pin_line("unlock", BAD));
        }
        assert_eq!(h.state(), DeviceState::LockedOut);
        assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true));
        let mut h = power_on(h.flash);
        assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true));

        // A factory reset cut at any point, then repeated.
        let image = prod_device(5, false).flash.snapshot();
        let reset = pin_line("factoryReset", PIN);
        let mut h = power_on(flash_from(&image));
        let before = h.flash.write_ops();
        assert!(succeeded(&call(&mut h, &reset)));
        assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true));
        for cut in 0..h.flash.write_ops() - before {
            let mut h = power_on(flash_from(&image));
            h.flash.fail_write_after(cut, true);
            call(&mut h, &reset);
            let mut flash = h.flash;
            flash.clear_op_faults();
            let mut h = power_on(flash);
            if h.state() != DeviceState::Uninitialized {
                advance(&mut h, 60);
                // With the key already gone there is no PIN to check.
                h.set_physical_recovery_authorized(true);
                let r = call(&mut h, &reset);
                assert!(succeeded(&r), "cut at {cut}: {r}");
                assert_eq!(storage::KEY.both_erased(&mut h.flash), Ok(true), "{cut}");
            }
        }
    }

    #[test]
    fn a_maximum_sequence_key_record_does_not_swallow_a_replacement() {
        for case in KEY_WRITES {
            for (seq_a, seq_b) in [
                (Some(u32::MAX), None),
                (None, Some(u32::MAX)),
                (Some(u32::MAX - 1), Some(u32::MAX)),
                (Some(u32::MAX), Some(u32::MAX)),
                (Some(0x7FFF_FFFF), Some(0x8000_0000)),
            ] {
                let ctx = format!("{case:?} {seq_a:?} {seq_b:?}");
                let mut flash = flash_from(&case.image());
                let record = stored_key(&mut flash).unwrap();
                for (region, seq) in [(Region::KeyA, seq_a), (Region::KeyB, seq_b)] {
                    flash.erase(region).unwrap();
                    if let Some(seq) = seq {
                        storage::plant_record(&mut flash, region, seq, &record);
                    }
                }
                let mut h = case.device(flash);
                let r = call(&mut h, &case.line());
                assert!(succeeded(&r), "{ctx}: {r}");
                let new = stored_key(&mut h.flash).unwrap();
                assert_ne!(new, record, "{ctx}");
                assert_serves(h.flash, &new, case.changes_pin(), &ctx);
            }
        }
    }

    impl KeyWrite {
        /// Like [`Self::device`], unlocking with whichever PIN is in force.
        fn device_with_pin(self, flash: MockFlash, new_pin: bool) -> MockHsm {
            let mut h = power_on(flash);
            if matches!(self, KeyWrite::ChangePinUnlocked | KeyWrite::RotateProd) {
                advance(&mut h, 60);
                let pin = if new_pin { NEW_PIN } else { PIN };
                let r = call(&mut h, &pin_line("unlock", pin));
                assert!(succeeded(&r), "{self:?}: {r}");
            }
            h
        }
    }

    fn assert_no_live_secrets_if_prod(h: &MockHsm, ctx: &str) {
        if h.config.map(|c| c.mode) == Some(Mode::Prod) {
            assert_no_live_secrets(h, ctx);
        }
    }
}
