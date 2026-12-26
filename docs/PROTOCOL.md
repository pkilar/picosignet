# PicoSignet wire protocol

The device speaks the cerberus `ssh-cert-signer` protocol verbatim, plus an
additive `hsm` management envelope. This document is the authoritative wire
spec.

## Framing

- One JSON object per line, terminated by `\n` (0x0A), UTF-8. A line that is
  not a JSON object (an array, for example) is answered with
  `{"error":"json.Unmarshal failed: request must be a JSON object"}`. The
  same holds one level down: each request variant (`signSshKey`, `hsm`, ...)
  and each `hsm` command is a JSON object or `null` (absent), never an array.
- Request = exactly one variant set (see below). The device rejects a line with
  more than one signer-path/`hsm` variant.
- The device caps a request line at **16 KiB** (the enclave caps at 256 KiB —
  see [Divergences](#divergences-from-cerberus)). Oversize lines are drained to
  the next newline and answered with a top-level error.
- The response is one JSON object + `\n`. Every signer-path failure is a
  **top-level** `{"error":"<string>"}`, exactly as cerberus does.
- A response is at most **32 KiB** (not counting the `\n`). The largest
  legitimate one, a certificate issued for a full-size request, is under
  24 KiB; anything longer is replaced by `{"error":"response too large"}`.
- Error messages repeat at most 64 bytes of the request's own text. A longer
  string is cut, with `...` after the closing quote. The description in a
  `json.Unmarshal failed: ` message is cut at 256 bytes.
- A request body (`signSshKey`, `loadKeySigner`, `ping`, `getEnclaveMetrics`)
  or `hsm` command body with a field it does not have, a misspelt or
  differently cased one included, is refused before anything is done:
  `{"error":"invalid request: unknown field \"x\""}` for the former,
  `ERR_BAD_REQUEST` with `unknown field "x"` for the latter. The same holds
  one level up: a key beside the request variants gets the top-level error,
  and a key beside the commands inside `hsm` gets `ERR_BAD_REQUEST`. Nothing
  is skipped, so an option written at the wrong level is never silently
  dropped.

## Signer-path requests (cerberus-compatible)

The request envelope (mirrors `messages.Request`):

```json
{ "loadKeySigner": {...}, "signSshKey": {...}, "ping": {...}, "getEnclaveMetrics": {...} }
```

### `signSshKey`

```json
{"signSshKey":{
  "ssh_key": "ssh-ed25519 AAAA… comment",   // bare authorized_keys; no options/trailing data
  "key_id": "user@host",
  "principals": ["user","admin"],            // 1..100, none blank (see Limits)
  "validity": "8h",                          // Go duration string, >0, <=24h
  "permissions":      {"permit-pty":""},     // optional → cert Extensions
  "custom_attributes":{"login@x":"alice"},   // optional → merged into Extensions
  "critical_options": {"force-command":"…"}  // optional → cert CriticalOptions
}}
```

Response: `{"signSshKey":{"signed_key":"ssh-ed25519-cert-v01@openssh.com AAAA…"}}`
(single-line OpenSSH certificate, no trailing whitespace).

**Certificate population** (identical to cerberus): random 32-byte nonce, random
`uint64` serial, `CertType` = user always, `KeyId`/`ValidPrincipals` from the
request, `ValidAfter` = now − 300 s, `ValidBefore` = now + validity rounded up to
whole seconds (so `500ms` gives 1 s, not a certificate that is already expired;
cerberus truncates), `Extensions`
= `permissions ∪ custom_attributes` (key collision rejected), `CriticalOptions`
from the request. Signed with the device's ECDSA P-384 CA key
(`ecdsa-sha2-nistp384`, SHA-384). The ECDSA nonce is hedged: RFC 6979's
deterministic nonce with 48 fresh DRBG bytes mixed in, so two signatures of the
same data differ. Every signature is verified against the stored CA public key
before it is released; one that does not verify is withheld with
`{"error":"internal error: certificate signature failed its self-check"}`.
User keys of every type listed below are still accepted; only the CA key type
changed.

**Limits** beyond cerberus, checked before the value is parsed or repeated.
Lengths are in bytes. A control character here is U+0000–U+001F, U+007F–U+009F
(the C0 and C1 controls and DEL), the line and paragraph separators U+2028 and
U+2029, or a bidirectional embedding, override or isolate control
(U+202A–U+202E, U+2066–U+2069).

| Field                                                  | Limit                                                        |
| ------------------------------------------------------ | ------------------------------------------------------------ |
| `principals`                                           | 1..100 entries of 1..256 bytes, not blank, no control chars  |
| `key_id`                                               | 1..256 bytes, not blank, no control chars                    |
| `validity`                                             | ≤64 bytes                                                    |
| `permissions`, `custom_attributes`, `critical_options` | ≤64 entries each                                             |
| names in those maps                                    | 1..128 bytes, no control chars                               |
| values in those maps                                   | ≤4096 bytes, no NUL (line breaks and tabs are allowed)       |

The errors name the field and the limit, never the value, e.g.
`invalid request: principal at index 0 exceeds 256 bytes`.

**Validation** runs in cerberus's order and reproduces its error strings:
field-presence → `time.ParseDuration` → principals → permissions∩custom_attrs →
key parse → algorithm/size (RSA 2048–8192, ECDSA P-256/384/521, Ed25519) →
duration sign → duration ≤ 24 h.

### `ping`

`{"ping":{}}` → `{"pong":{"signerLoaded":bool}}` where `signerLoaded` is true
only when the device is operational **and** has a loaded key **and** the clock
is set (so a host load-balancer treats an un-provisioned/locked/clock-unset
device as unhealthy).

### `loadKeySigner`

`{"loadKeySigner":{"credentials":{…}}}` (`credentials` is the only field) → `{"loadKeySigner":{"success":true}}` if
a signer is available (dev, or prod after unlock), else top-level
`{"error":"CA signer is not initialized; call LoadKeySigner first"}`. A device
whose CA key is still Ed25519 (see [Ed25519 CA keys](#ed25519-ca-keys-from-earlier-firmware))
answers `loadKeySigner` and `signSshKey` with the rotation message instead. **The AWS
credentials are ignored** — the device has no KMS dependency.

### `getEnclaveMetrics`

`{"getEnclaveMetrics":{}}` → `{"enclaveMetrics":{"cpu":{…},"memory":{…}}}` with
the same JSON shape as the enclave. CPU is device uptime in the `user` slot,
zero elsewhere; memory reports total SRAM and the firmware's free-heap estimate.

## `hsm` management envelope (additive)

A fifth request variant carries device provisioning/lifecycle. Management
**errors** stay *inside* the `hsm` response as a structured object (signer-path
errors stay top-level). The bridge firewalls these away from network clients
by default; see `PROVISIONING.md` for the per-listener `+mgmt` opt-in and
`--allow-remote-mgmt`.

On a listener without management, the bridge never forwards the client's line
as is. The line must be one JSON object, and a key equal to `hsm` in any letter
case is refused with
`{"error":"management commands are not permitted over the network"}`. The
line must name exactly one of the four signer-path variants, with only the
fields that variant has; the device then gets a line rebuilt from what the
bridge parsed. A line that fails these checks for any other reason (an unknown
key at either level, a repeated key, two variants, trailing data) is answered
by the bridge with `{"error":"json.Unmarshal failed: …"}` and never reaches
the device.

The bridge answers a request line longer than its 256 KiB limit with
`{"error":"request too large (max 262144 bytes)"}` and closes the connection,
rejects any line over the device's 16 KiB cap with
`{"error":"request too large (max 16384 bytes)"}` without contacting the device,
and reports device I/O failures to clients only as
`{"error":"device unavailable"}`; details go to the bridge log. Only
newline-terminated lines are forwarded; a line cut short by a timeout or
disconnect is discarded.

Error object: `{"code":"ERR_*","message":"…","remainingAttempts":N,"backoffMs":N}`
(the last two only on PIN failures/backoff).

| Command          | Request                                                                            | Success response                                                                                                                 |
| ---------------- | ---------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| init (dev)       | `{"hsm":{"init":{"mode":"dev"}}}`                                                  | `{"hsm":{"init":{"ok":true,"mode":"dev"}}}`                                                                                      |
| init (prod)      | `{"hsm":{"init":{"mode":"prod","pin":"…","maxRetries":10,"wipeOnLockout":false}}}` | `{"hsm":{"init":{"ok":true,"mode":"prod"}}}`                                                                                     |
| generateKey      | `{"hsm":{"generateKey":{"force":false,"pin":"…"}}}`                                | `{"hsm":{"generateKey":{"ok":true,"publicKey":"ecdsa-sha2-nistp384 AAAA… picosignet-ca"}}}`                                      |
| getPublicKey     | `{"hsm":{"getPublicKey":{}}}`                                                      | `{"hsm":{"getPublicKey":{"publicKey":"…"}}}`                                                                                     |
| unlock           | `{"hsm":{"unlock":{"pin":"…"}}}`                                                   | `{"hsm":{"unlock":{"ok":true}}}`                                                                                                 |
| lock             | `{"hsm":{"lock":{}}}`                                                              | `{"hsm":{"lock":{"ok":true}}}`                                                                                                   |
| setTime          | `{"hsm":{"setTime":{"unixSeconds":N}}}`                                            | `{"hsm":{"setTime":{"ok":true,"uptimeMs":…,"previousSet":bool}}}`                                                                |
| status           | `{"hsm":{"status":{}}}`                                                            | see below                                                                                                                        |
| changePin        | `{"hsm":{"changePin":{"currentPin":"…","newPin":"…"}}}`                            | `{"hsm":{"changePin":{"ok":true}}}`                                                                                              |
| addEntropy       | `{"hsm":{"addEntropy":{"hex":"…"}}}` (≤1024 B)                                     | `{"hsm":{"addEntropy":{"ok":true}}}`                                                                                             |
| selfTest         | `{"hsm":{"selfTest":{}}}`                                                          | per-test pass/fail (below)                                                                                                       |
| factoryReset     | `{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"…"}}}`                            | `{"hsm":{"factoryReset":{"ok":true}}}`                                                                                           |
| rebootBootloader | `{"hsm":{"rebootBootloader":{"pin":"…"}}}`                                              | `{"hsm":{"rebootBootloader":{"ok":true}}}`, then the device resets into the USB bootloader (BOOTSEL) ~90 ms later for reflashing |

**`factoryReset`/`rebootBootloader` authorization**: free from `uninitialized`
and `devReady` (nothing to protect yet, and dev mode has no PIN by design).
From `prodLocked`/`prodReady`, either a correct `pin` (verified with the same
tick/backoff/lockout accounting as `unlock` — a wrong guess counts the same)
or the physical recovery gesture is required; USB access alone does not
authorize destruction or a reflash-enabling reboot. GPIO15 is internally
pulled high and sampled exactly once during boot; holding it low while
resetting latches recovery for that boot only. From `lockedOut`, only the
physical gesture is accepted — a `pin` is never verified after exhaustion.
The same holds for `storageFault`.

**Recovery boot**: while the gesture is latched, `status` reports
`physicalRecovery:true` and the device is for recovery only. `unlock` on a
production device with PIN attempts left answers `ERR_RECOVERY_BOOT`
(`physical recovery boot: remove the strap and reset before unlocking`)
without looking at the PIN or spending an attempt, and no CA key is loaded in
either mode, so `signSshKey` and `loadKeySigner` return the no-signer error.
`factoryReset`, `rebootBootloader` and the first `setTime` re-anchor work as
above, as does `generateKey` in dev mode. Since a recovery boot never unlocks,
a production key cannot be rotated during one.

**Attempt accounting**: every command that takes a `pin` counts an attempt
only once the device can check it. If the key record or the device secret
cannot be read, the reply is `ERR_FLASH`, `ERR_NO_KEY` or `ERR_INTERNAL` and
nothing is counted. `unlock` verifies the PIN even when already unlocked: a
wrong one is `ERR_BAD_PIN` and costs an attempt.

**Erasure and failed writes**: `factoryReset` answers `ok` only when both
copies of the key, config and time-floor records read back fully erased; only
then is the attempt counter cleared, and the clock is unset with it
(`clockSet:false`). The key is erased first: if it cannot be, the config, the
time floor and the attempt counter are left as they were, so the key is never
left behind without them. `init` that fails to write a record erases what it wrote.
After a failed `init`, `generateKey` or `changePin` the device rereads flash, so
`status` shows what is really there (a write can land and still report an
error), and an unlocked production device is locked.

**Replacing the key record**: `init`, `generateKey` and `changePin` answer `ok`
only once both copies of the key record read back with the new record, so no old
PIN or CA key is left to fall back to. Otherwise the reply is `ERR_FLASH`, with
one of these messages:

- `failed to write key`: the new record was not confirmed stored. After
  `generateKey` or `changePin` either the old or the new key and PIN are in
  force: check with `getPublicKey` and `unlock`.
- `the new key is in force, but an older copy of the key record may remain`
  (`generateKey`; read the new public key with `getPublicKey`), or
  `the new PIN is in force, but an older copy of the key record may remain`
  (`changePin`).

`init` treats both cases as a failed write: it erases what it wrote and answers
`failed to write key`.

The reread repairs a key copy that differs from the one in use, as every boot
does ([FLASH_LAYOUT.md](FLASH_LAYOUT.md)). While a repair has failed and the
copies still differ, `selfTest` reports `flashCrc: "fail"`; until it reports
`pass`, treat the old PIN or CA key as still present in flash.

**`rebootBootloader`**: once accepted, the CA key, wrapping key and DRBG state
are cleared from RAM in every mode. If the port is closed or the bus reset
before the reply has gone out, the reboot is cancelled and the device is as
after a restart: a production device locked, a dev device with its key
loaded again.

**`storageFault`**: boot found a config, key or PIN-counter record that exists
but could not be read, authenticated or decoded, so the mode and retry budget
are unknown. The same state is reported when the device secret is unavailable
and any config, key or time-floor sector is not erased (`the device secret is
unavailable, so the stored records cannot be checked; …`, with
`otpSecret: false`); nothing is erased or rewritten.
`init`, `generateKey`, `unlock`, `lock` and `changePin` fail with `ERR_FLASH`
and nothing is signed. A reboot retries the read (a transient fault clears);
`factoryReset` under physical recovery erases everything. Only two erased
copies count as "no record"; before this state existed, an unreadable config
looked like `uninitialized` and accepted `init`. `unlock` also refuses with
`ERR_LOCKED_OUT`, without deriving a key, whenever the persisted attempt
count has reached `maxRetries`.
Legacy wire requests containing `force:true` have no authorization effect.

`status` payload: `state` (`uninitialized`/`devReady`/`prodLocked`/`prodReady`/
`lockedOut`/`storageFault`), `mode`, `keyPresent`, `keyType` (with a key:
`ecdsa-sha2-nistp384`, or `ssh-ed25519` for a key that must be rotated),
`unlocked`, `clockSet`, `unixSeconds`,
`uptimeMs`, `retryRemaining` (prod; omitted when the attempt counter cannot be
read), `physicalRecovery` (the recovery strap was held at boot), `fwVersion`, `serial` (chip id hex, from
OTP; also the USB serial number), `heapFreeBytes`, plus the security posture: `otpSecret` (per-device
wrapping secret present and loaded; false for a boot whose OTP read failed), `glitchArmed` (voltage-glitch detectors
armed), `secureBoot` (bootrom signed-boot enforcement burned: `SECURE_BOOT_ENABLE` set in
`CRIT1` copy R0 and in at least 5 of its 8 redundant rows 0x40–0x47, a
deliberately conservative reading; unreadable rows count as unset), `glitchReset`
(the last chip reset was a glitch-detector trigger). The simulator reports
`otpSecret:true` (mock secret) and the other three false
(`physicalRecovery` is true when it runs with `--physical-recovery`).
`legacyRecords` is present, and `true`, while any record in use was written by
earlier firmware and is not authenticated
([FLASH_LAYOUT.md](FLASH_LAYOUT.md)); `unlock` once (dev mode: the next boot)
migrates them.

**Unmigrated records**: while the key record is one of those, a locked device
reports nothing taken from it. `getPublicKey` answers `ERR_LOCKED` (`the stored
key record is from earlier firmware and is not authenticated; unlock once so
the records can be migrated`), `status` omits `keyType` (`keyPresent` stays
`true`), and `generateKey` answers the same error while the config or time
floor is unmigrated too. `changePin` and `generateKey` answer `ERR_FLASH`
(`the records could not be migrated…`) if the config and time floor cannot be
rewritten first.

`selfTest` payload: `{"ok":bool,"tests":{"p384Kat","sha2Kat","aeadKat",
"drbgHealth","flashCrc","otpSecret"}}` each `"pass"`/`"fail"`; `ok` is true only
when all six pass. `p384Kat` checks the deterministic ECDSA P-384/SHA-384
signature of RFC 6979 A.2.6 ("sample") byte for byte and verifies it under the
public key the device derives from the published private key. `drbgHealth` draws a fresh sample from the TRNG through the
startup health tests and reseeds the DRBG with it. `flashCrc` checks every copy
of the config, key and time-floor records (each must verify its tag, or for an
unmigrated record its CRC, or be fully erased) and that the PIN-attempt log decodes, so it also fails after a torn
write that left one copy damaged while the other still serves reads. It also
fails while a failed repair of the key record leaves its two copies unequal.

### Notable behaviors

- **Time**: the device has no battery-backed RTC and the signing protocol
  carries no timestamp. Push wall-clock time with `setTime`; the device tracks
  it as `monotonic + offset`. Until time is set, `signSshKey` fails closed with
  `{"error":"device clock not set; send hsm.setTime first"}`. The bridge sends
  `setTime` on connect and every 5 minutes. The first accepted time is an
  immutable monotonic trust anchor for that boot, so repeated individually
  small resyncs cannot ratchet time forward. A power-fail-safe A/B record
  persists a trusted floor that advances with measured uptime (saved every
  minute); after reboot, a normal first set must remain within 15 minutes of
  it, and no later set may put the clock more than 15 minutes ahead of it
  either. An accepted `setTime` stores a floor whenever there is none. That
  first set may move the floor forward by at most the drift allowance
  (900 s, refilled at 900 s per day of uptime) to cover the downtime; later
  resyncs never move it. GPIO15 held low during reset authorizes a larger
  legitimate re-anchor, for example after a long power-off.
- **Entropy**: the RP2350 hardware TRNG is sampled raw (its built-in
  post-processing bypassed), health-checked on-device (repetition-count and
  adaptive-proportion tests modelled on SP 800-90B, with fixed cutoffs that
  catch a stuck or grossly biased source; not an SP 800-90B assessment), then
  1024 raw bytes per seed are SHA-512-conditioned into a ChaCha20 DRBG. `addEntropy` mixes host-supplied bytes in additively — never as a sole
  source.
- **Modes are not switched in place**: dev↔prod requires `factoryReset` (which
  destroys the key) then `init`. This is the one-way production property.
- **prod init generates the key** (it has the PIN); `generateKey` in dev creates
  the key, and in prod (unlocked) rotates it with `force`. Replacing an existing
  prod key destroys the old one, so `force` also needs `pin` there (verified and
  counted like `unlock`); without it the reply is `ERR_BAD_REQUEST`. Dev mode
  has no PIN and ignores the field.

### Ed25519 CA keys from earlier firmware

Earlier firmware generated an Ed25519 CA key. NSA's December 2026 advisory
(see [THREAT_MODEL.md](THREAT_MODEL.md)) moves roots of trust off EdDSA to
P-384, so this firmware generates only P-384 keys and never signs with an
Ed25519 one. A device upgraded with an Ed25519 key keeps its key record, mode
and PIN:

- `status` reports `keyType:"ssh-ed25519"`.
- `unlock` and `changePin` work as before; `changePin` keeps the key Ed25519.
- `signSshKey` and `loadKeySigner` return the top-level error
  `{"error":"the CA key is Ed25519, which this firmware no longer signs with; unlock and rotate it with hsm.generateKey (force: true), then trust the new CA public key"}`,
  and `ping` reports `signerLoaded:false`.
- `getPublicKey` returns `ERR_LEGACY_KEY` with the same message, so nothing
  hands out the old CA key for a new `TrustedUserCAKeys` entry.
- `generateKey` with `force:true` (dev, or prod after `unlock` and with `pin`)
  replaces it with a P-384 key wrapped under the current PIN.

To migrate: flash the firmware, `unlock`, run `generateKey` with `force:true`
and the PIN,
add the returned `ecdsa-sha2-nistp384` line to sshd's `TrustedUserCAKeys`, and
remove the old `ssh-ed25519` CA line once certificates it signed have expired
(24 h at most).

### Error codes

`ERR_BAD_REQUEST`, `ERR_ALREADY_INIT`, `ERR_NOT_INIT`, `ERR_NO_KEY`,
`ERR_KEY_EXISTS`, `ERR_LEGACY_KEY`, `ERR_LOCKED`, `ERR_BAD_PIN`, `ERR_LOCKED_OUT`,
`ERR_BAD_MODE`, `ERR_ENTROPY`, `ERR_FLASH`, `ERR_BUSY`, `ERR_INTERNAL`,
`ERR_RECOVERY_BOOT`.

## Status LED

The on-board WS2812 (data on GPIO16 on the Waveshare RP2350-One and on GPIO22
on the Tenstar RP2350-USB; no power-enable pin) shows the device state at a
glance:

| State                | Color                                                                               |
| -------------------- | ----------------------------------------------------------------------------------- |
| Uninitialized        | blue                                                                                |
| DevReady / ProdReady | green                                                                               |
| ProdLocked           | amber                                                                               |
| LockedOut            | red                                                                                 |
| processing a request | white (held for the duration — a slow Argon2id unlock visibly holds white for ~1 s) |

## State machine

![PicoSignet device state machine](state-machine.svg)

On a [recovery boot](#hsm-management-envelope-additive) nothing is unlocked or
signed in any state.

Always allowed (any state): `ping`, `getEnclaveMetrics`, `status`, `setTime`,
`selfTest`, `addEntropy`. `getPublicKey` works whenever a key is present (the
public key is stored in the clear), except while its record is unmigrated and the
device is locked. `signSshKey`/`loadKeySigner` succeed only in
`DevReady`/`ProdReady` with a key and a set clock.

## Wire-contract provenance

The signer-path contract is mirrored field-for-field from the cerberus source —
re-check these if cerberus ever changes the wire format:

- `messages/messages.go` — request/response wire types.
- `ssh-cert-signer/internal/handlers/sign-public-key.go` — validation order,
  exact error strings, certificate population.
- `ssh-cert-signer/cmd/ssh-cert-signer/main.go` — framing (one JSON object +
  `\n` per message), 256 KiB max request, 32 connections, 5 s deadlines,
  top-level `{"error":…}` routing for all failures.
- `ssh-cert-api/internal/enclave/client.go` — client dials VSOCK CID 16 /
  port 5000 per request, 30 s deadline.
- `constants/constants.go` — `EnclaveCID = 16`, `EnclaveListeningPort = 5000`.

The differential suite (`tests/differential/`) is the living enforcement of this
contract: every issued certificate is compared field-by-field against
`golang.org/x/crypto/ssh`.

## Divergences from cerberus

These are the only places the device's behavior differs from the enclave; none
affect a correctly-formed signing request within the [limits](#signsshkey):

1. **Request size cap**: 16 KiB on the device vs 256 KiB on the enclave. A
   large realistic request (RSA-8192 key + 100 principals + maps) is ≈6 KiB.
   Oversize lines get `{"error":"request too large (max 16384 bytes)"}`.
2. **Parse-error text**: for a malformed public key, the enclave forwards
   `x/crypto/ssh`'s exact parse-error string; the device emits
   `failed to parse public key: invalid authorized key`. Both reject. RSA > 8192
   is rejected at the device's policy step (`rejected public key: RSA key too
   large…`) rather than at the parser. The differential suite asserts the
   accept/reject decision and class, not these byte strings; all
   `invalid request:` / duration / `RSA key too small` messages **are**
   byte-identical.
3. **VSOCK CID on non-Nitro hosts**: `ssh-cert-api` dials VSOCK CID 16. A plain
   Linux host cannot bind a vsock listener as CID 16 (loopback is CID 1). The
   drop-in path is the `CERBERUS_SIGNER_ENDPOINT` override (implemented on the
   cerberus `usbhsm-signer-endpoint` branch): run the bridge on TCP/Unix and set
   `CERBERUS_SIGNER_ENDPOINT=tcp://127.0.0.1:5000`. Unset, the API keeps dialing
   VSOCK CID 16 unchanged. Alternatives that need no api change: run the bridge
   in a VM whose CID is 16, or `socat` a vsock CID-16 listener to the bridge.
   See `docs/PROVISIONING.md`.
4. **Stricter requests**: the field limits and control-character rules under
   [`signSshKey`](#signsshkey), and unknown fields being refused at every
   level (the enclave ignores them).
5. **USB VID/PID**: interim `1209:000A` (pid.codes community VID) with product
   string `PicoSignet`; apply for a permanent pid.codes PID before distribution.
