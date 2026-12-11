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
use crate::storage::{self, Argon2Params, DeviceConfig, KeyAlg, KeyBlob, Mode, WrapType};
use crate::timefloor::{self, TimeFloor};
use crate::validate::validate;
use crate::wrap::{dev_kek, pin_kek, unwrap_secret, wrap_secret};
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
/// public half is stored in the clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredCa {
    /// The P-384 CA public key.
    P384(CaPublicKey),
    /// An Ed25519 key written by earlier firmware. The device still unlocks
    /// it and changes its PIN, so it can be rotated, but never signs with it or
    /// serves its public key.
    LegacyEd25519,
}

impl StoredCa {
    /// `None` only if a P-384 record's public key has the wrong length, which
    /// [`KeyBlob::from_bytes`] already rules out.
    fn from_blob(kb: &KeyBlob) -> Option<StoredCa> {
        Some(match kb.alg {
            KeyAlg::P384 => StoredCa::P384(kb.pubkey.as_slice().try_into().ok()?),
            KeyAlg::Ed25519 => StoredCa::LegacyEd25519,
        })
    }

    fn key_type(self) -> &'static str {
        match self {
            StoredCa::P384(_) => keys::KEY_TYPE,
            StoredCa::LegacyEd25519 => "ssh-ed25519",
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

/// The device session and dispatcher.
pub struct Hsm<E: EntropySource, M: Monotonic, F: FlashStore> {
    entropy: E,
    mono: M,
    flash: F,
    drbg: Drbg,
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
            clock: Clock::new(),
            state: DeviceState::Uninitialized,
            config: None,
            ca: None,
            stored_ca: None,
            wrap_kek: None,
            wrap_salt: None,
            pin_backoff_until_ms: 0,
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
    pub fn set_physical_recovery_authorized(&mut self, authorized: bool) {
        self.physical_recovery_authorized = authorized;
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

    fn load_from_flash(&mut self) {
        // Only two erased copies mean "absent". A read error or a record that
        // does not decode must not look like an uninitialized device (which
        // accepts `init`) or like a key-less one.
        let cfg = read_decoded(&mut self.flash, storage::CONFIG, DeviceConfig::from_bytes);
        let keyblob = read_decoded(&mut self.flash, storage::KEY, KeyBlob::from_bytes);
        match TimeFloor::load(&mut self.flash, &self.mono) {
            Ok(floor) => {
                self.time_floor = floor;
                self.trusted_time_floor_unavailable = false;
            }
            Err(_) => {
                self.time_floor = None;
                self.trusted_time_floor_unavailable = true;
            }
        }
        let (cfg, keyblob) = match (cfg, keyblob) {
            (Ok(cfg), Ok(keyblob)) => (cfg, keyblob),
            _ => {
                self.enter_storage_fault();
                return;
            }
        };
        let stored_ca = match keyblob.as_ref().map(StoredCa::from_blob) {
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
                        // No OTP secret => no KEK: the device stays DevReady
                        // for status purposes but cannot load or wrap a key
                        // (fail closed; status reports otpSecret:false).
                        if let Ok(secret) = self.flash.device_secret() {
                            let kek = dev_kek(&secret);
                            if let Some(kb) = keyblob {
                                if let Ok(secret) = unwrap_secret(&kek, &kb) {
                                    self.ca = live_ca(&kb, &secret);
                                }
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
        self.save_time_floor_uptime();
        let resp = self.handle(line);
        serde_json::to_vec(&resp).unwrap_or_else(|_| br#"{"error":"internal error"}"#.to_vec())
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
        let req: Request = match serde_json::from_slice(line) {
            Ok(r) => r,
            Err(e) => return Response::error(format!("json.Unmarshal failed: {e}")),
        };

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

        if req.load_key_signer.is_some() {
            self.handle_load_key_signer()
        } else if let Some(s) = req.sign_ssh_key {
            self.handle_sign(s)
        } else if req.ping.is_some() {
            self.handle_ping()
        } else if req.get_enclave_metrics.is_some() {
            self.handle_metrics()
        } else if let Some(h) = req.hsm {
            Response {
                hsm: Some(self.handle_hsm(h)),
                ..Default::default()
            }
        } else {
            Response::error("unexpected command")
        }
    }

    // ---- signer path ------------------------------------------------------

    /// The P-384 CA key and its stored public key, when the device can sign.
    fn signer(&self) -> Option<(&CaKey, &CaPublicKey)> {
        if !self.state.signer_ready() {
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

        if let Some(r) = h.init {
            self.hsm_init(r)
        } else if let Some(r) = h.generate_key {
            self.hsm_generate_key(r)
        } else if h.get_public_key.is_some() {
            self.hsm_get_public_key()
        } else if let Some(r) = h.unlock {
            self.hsm_unlock(r)
        } else if h.lock.is_some() {
            self.hsm_lock()
        } else if let Some(r) = h.set_time {
            self.hsm_set_time(r)
        } else if h.status.is_some() {
            self.hsm_status()
        } else if let Some(r) = h.change_pin {
            self.hsm_change_pin(r)
        } else if let Some(r) = h.add_entropy {
            self.hsm_add_entropy(r)
        } else if h.self_test.is_some() {
            self.hsm_self_test()
        } else if let Some(r) = h.factory_reset {
            self.hsm_factory_reset(r)
        } else if let Some(r) = h.reboot_bootloader {
            self.hsm_reboot_bootloader(r)
        } else {
            HsmResponse::err(ERR_BAD_REQUEST, "exactly one hsm command expected")
        }
    }

    /// Request a reboot into the USB mass-storage bootloader after the response
    /// is sent. The actual reset is hardware-specific, so the core only sets a
    /// flag the firmware consumes via [`Self::take_reboot_requested`]; the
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
                        "persistent state could not be read at boot; hold physical recovery low during reset",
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
        self.reboot_requested = true;
        HsmResponse::with(|r| r.reboot_bootloader = Some(OkResp { ok: true }))
    }

    fn hsm_init(&mut self, req: InitReq) -> HsmResponse {
        if self.state == DeviceState::StorageFault {
            return storage_fault();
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
                if storage::CONFIG
                    .write(&mut self.flash, &cfg.to_bytes())
                    .is_err()
                {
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
                if storage::KEY
                    .write(&mut self.flash, &blob.to_bytes())
                    .is_err()
                {
                    return HsmResponse::err(ERR_FLASH, "failed to write key");
                }
                let cfg = DeviceConfig {
                    mode: Mode::Prod,
                    argon2: DEFAULT_ARGON,
                    max_retries,
                    wipe_on_lockout: wipe,
                    fw_version: fw_version_triple(),
                };
                if storage::CONFIG
                    .write(&mut self.flash, &cfg.to_bytes())
                    .is_err()
                {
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
            DeviceState::StorageFault => storage_fault(),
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
                if storage::KEY
                    .write(&mut self.flash, &blob.to_bytes())
                    .is_err()
                {
                    return HsmResponse::err(ERR_FLASH, "failed to write key");
                }
                let line = authorized_line(&pubkey, CA_COMMENT);
                self.ca = Some(LiveCa::P384(ca));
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
            None => HsmResponse::err(ERR_NO_KEY, "no CA key present"),
        }
    }

    fn hsm_unlock(&mut self, req: UnlockReq) -> HsmResponse {
        match self.state {
            DeviceState::StorageFault => storage_fault(),
            DeviceState::ProdReady => {
                HsmResponse::with(|r| r.unlock = Some(UnlockResp { ok: true }))
            }
            DeviceState::ProdLocked => match self.verify_pin(&req.pin) {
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
            },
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
            DeviceState::StorageFault => storage_fault(),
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
        if let Some(floor) = self.time_floor.as_mut() {
            if floor.save_uptime(&mut self.flash, &self.mono).is_err() {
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
        if first_set && !self.physical_recovery_authorized {
            if let Some(floor) = self.time_floor.map(|tf| tf.now(&self.mono)) {
                let too_far = match req.unix_seconds.checked_sub(floor) {
                    Some(delta) => delta.unsigned_abs() > crate::clock::MAX_DRIFT_SECS as u64,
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
                // Only the first set of a boot can move the floor. Later
                // resyncs never do: the floor advances with measured uptime.
                let new_floor = match self.time_floor {
                    _ if !first_set => None,
                    // First time ever set, or a deliberate re-anchor under
                    // physical recovery: trust the host's time.
                    None => Some((req.unix_seconds, timefloor::MAX_ALLOWANCE_SECS)),
                    Some(_) if self.physical_recovery_authorized => {
                        Some((req.unix_seconds, timefloor::MAX_ALLOWANCE_SECS))
                    }
                    // Otherwise only as far as the drift allowance covers.
                    Some(tf) => tf.absorb(&self.mono, req.unix_seconds),
                };
                if let Some((floor, allowance)) = new_floor {
                    match TimeFloor::store(&mut self.flash, &self.mono, floor, allowance) {
                        Ok(tf) => self.time_floor = Some(tf),
                        Err(_) => {
                            return HsmResponse::err(
                                ERR_FLASH,
                                "failed to persist trusted time floor",
                            )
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
            Some(c) if c.mode == Mode::Prod => {
                let used = pin::count(&mut self.flash).unwrap_or(0);
                Some((c.max_retries as u32).saturating_sub(used as u32))
            }
            _ => None,
        };
        let unix_seconds = self.clock.now_unix(&self.mono);
        let resp = StatusResp {
            state: self.state.as_str().to_string(),
            mode: mode.to_string(),
            key_present: self.stored_ca.is_some(),
            key_type: self.stored_ca.map(|k| k.key_type().to_string()),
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
        };
        HsmResponse::with(|r| r.status = Some(resp))
    }

    fn hsm_change_pin(&mut self, req: ChangePinReq) -> HsmResponse {
        match self.state {
            DeviceState::StorageFault => return storage_fault(),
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
        if storage::KEY
            .write(&mut self.flash, &blob.to_bytes())
            .is_err()
        {
            return HsmResponse::err(ERR_FLASH, "failed to write key");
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
        // Every copy of every record checks out against its CRC (or is
        // erased), and the PIN-attempt log decodes.
        let flash_ok = [storage::CONFIG, storage::KEY, storage::TIME_FLOOR]
            .iter()
            .all(|pair| pair.copies_intact(&mut self.flash) == Ok(true))
            && pin::count(&mut self.flash).is_ok();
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
                        "persistent state could not be read at boot; hold physical recovery low during reset to factory-reset",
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

        // Erase every persistent region and verify the sensitive records are
        // actually gone; do not claim success while key material may remain.
        let key_gone = self.erase_key_verified();
        let cfg_ok = storage::CONFIG.erase_both(&mut self.flash).is_ok();
        let time_ok = storage::TIME_FLOOR.erase_both(&mut self.flash).is_ok();
        let pin_ok = pin::reset(&mut self.flash).is_ok();
        let cfg_gone = matches!(storage::CONFIG.read_latest(&mut self.flash), Ok(None));
        let time_gone = matches!(storage::TIME_FLOOR.read_latest(&mut self.flash), Ok(None));

        if key_gone && cfg_ok && time_ok && pin_ok && cfg_gone && time_gone {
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

    // ---- helpers ----------------------------------------------------------

    /// Pre-tick the counter, derive the PIN KEK, and unwrap the seed. On a wrong
    /// PIN, applies backoff and lockout (wiping the key if configured) and
    /// returns the structured error response.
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

        let attempts = match pin::tick(&mut self.flash) {
            Ok(a) => a,
            Err(_) => return Err(HsmResponse::err(ERR_FLASH, "counter write failed")),
        };
        // Read the key blob first: the Argon2 salt that derives the KEK lives in
        // the blob (v2), so we need it before deriving. The pre-tick above
        // already counted this attempt, so doing flash reads here is safe.
        let blob = match storage::KEY.read_latest(&mut self.flash) {
            Ok(Some(b)) => match KeyBlob::from_bytes(&b) {
                Some(kb) => kb,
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
        let kek = match pin_kek(pin_str.as_bytes(), &blob.salt, &cfg.argon2, &secret) {
            Ok(k) => k,
            Err(_) => return Err(HsmResponse::err(ERR_INTERNAL, "key derivation failed")),
        };
        match unwrap_secret(&kek, &blob) {
            Ok(secret) => {
                self.reset_pin_counter_best_effort();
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

    /// Erase both copies of the CA key record and confirm no valid record
    /// remains, retrying once. Returns false if key material may still be
    /// readable in flash, so callers can fail closed instead of claiming the
    /// key was destroyed.
    fn erase_key_verified(&mut self) -> bool {
        for _ in 0..2 {
            let _ = storage::KEY.erase_both(&mut self.flash);
            if matches!(storage::KEY.read_latest(&mut self.flash), Ok(None)) {
                return true;
            }
        }
        false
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
        // must not fire on the next opener's first request.
        self.reboot_requested = false;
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
    pair: storage::AbPair,
    decode: impl FnOnce(&[u8]) -> Option<T>,
) -> Result<Option<T>, HalError> {
    match pair.read_latest_fail_closed(f)? {
        None => Ok(None),
        Some(bytes) => decode(&bytes).map(Some).ok_or(HalError::Flash),
    }
}

/// The refusal for anything that needs persistent state in `StorageFault`.
fn storage_fault() -> HsmResponse {
    HsmResponse::err(
        ERR_FLASH,
        "persistent state could not be read at boot; reboot, or factory-reset under physical recovery",
    )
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
mod tests {
    use super::*;
    use crate::hal::Region;
    use crate::keys::{parse_signature_blob, verify_raw};
    use crate::sshwire::{b64_decode, b64_encode, put_string, Reader};
    use crate::testhal::{MockClock, MockEntropy, MockFlash};
    use alloc::vec;
    use serde_json::Value;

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

        h.set_physical_recovery_authorized(true);
        let rotated = call(&mut h, r#"{"hsm":{"generateKey":{"force":true}}}"#);
        assert_eq!(rotated["hsm"]["generateKey"]["ok"], true, "{rotated}");
        assert_ne!(rotated["hsm"]["generateKey"]["publicKey"], original);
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
        assert!(storage::KEY.read_latest(&mut flash).unwrap().is_some());

        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let s = call(&mut h, r#"{"hsm":{"status":{}}}"#);
        assert_eq!(s["hsm"]["status"]["state"], "lockedOut", "{s}");
        assert_eq!(s["hsm"]["status"]["keyPresent"], false, "{s}");
        drop(h);
        assert!(storage::KEY.read_latest(&mut flash).unwrap().is_none());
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
                .write(&mut flash, &1_700_000_000i64.to_be_bytes())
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
        storage::TIME_FLOOR.write(&mut flash, b"short").unwrap();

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
                .read_latest(flash)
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
            .read_latest_fail_closed_located(&mut h.flash)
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
        assert_eq!(s["hsm"]["status"]["keyPresent"], true);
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
        let cfg_before = storage::CONFIG.read_latest(&mut flash).unwrap();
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
        let cfg_after = storage::CONFIG.read_latest(&mut flash).unwrap();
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
                let current = storage::KEY.read_latest(flash).unwrap().unwrap();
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
        storage::KEY.write(flash, &blob.to_bytes()).unwrap();
        legacy_pub
    }

    fn stored_blob(flash: &mut MockFlash) -> KeyBlob {
        KeyBlob::from_bytes(&storage::KEY.read_latest(flash).unwrap().unwrap()).unwrap()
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
        storage::KEY.write(&mut flash, &forged.to_bytes()).unwrap();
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
        storage::KEY.write(&mut flash, &blob.to_bytes()).unwrap();
        let mut h = Hsm::boot(MockEntropy::new(2), MockClock::new(), &mut flash);
        let s = call(&mut h, STATUS);
        assert_eq!(s["hsm"]["status"]["keyPresent"], true);
        assert_eq!(s["hsm"]["status"]["unlocked"], false);
        call(&mut h, r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#);
        assert!(call(&mut h, &sign_request("1h"))
            .get("signSshKey")
            .is_none());
    }
}
