# Flash & OTP layout

Persistent HSM state lives in two places on the Waveshare RP2350-One:

- the last eight 4 KiB sectors of the 4 MiB **QSPI flash** (records below) —
  external, dumpable, holds ciphertext, public data, retry state, and a
  persisted trusted-time floor;
- two pages of the RP2350's on-die **OTP** — holds the per-device wrapping
  secret that makes the flash records chip-bound.

`memory.x` carves the HSM sectors out of the firmware's `FLASH` region so code
can never grow into them — the linker errors if the binary exceeds the firmware
region, a hard ceiling protecting the key.

## QSPI flash (4 MiB)

| Region         | Offset     | Size      | Contents                                                         |
| -------------- | ---------- | --------- | ---------------------------------------------------------------- |
| Firmware (XIP) | `0x000000` | ~3.97 MiB | vector table, IMAGE_DEF block, code + rodata; ends at `0x3F8000` |
| TIME_A         | `0x3F8000` | 4 KiB     | trusted Unix-time floor record                                   |
| TIME_B         | `0x3F9000` | 4 KiB     | redundant trusted-time-floor copy                                |
| CONFIG_A       | `0x3FA000` | 4 KiB     | device config record                                             |
| CONFIG_B       | `0x3FB000` | 4 KiB     | redundant config copy                                            |
| KEY_A          | `0x3FC000` | 4 KiB     | wrapped CA key record                                            |
| KEY_B          | `0x3FD000` | 4 KiB     | redundant key copy                                               |
| PIN_COUNTER    | `0x3FE000` | 4 KiB     | PIN attempt tick log                                             |
| RESERVED       | `0x3FF000` | 4 KiB     | future (audit log)                                               |

There is no BOOT2 second-stage bootloader: the RP2350 bootrom boots directly
from the `IMAGE_DEF` metadata block (`.start_block`, placed right after the
vector table inside the first 4 KiB). Current firmware footprint is ≈190 KiB.

## Record format (TIME / CONFIG / KEY)

A/B pairs give power-fail safety. Each record:

```
magic "UHSM" (u32) | version (u16=2) | seq (u32) | payload_len (u16) | payload | crc32 (u32)
```

- **Read**: parse both copies; pick the highest `seq` whose CRC validates. A torn
  write leaves the older valid copy intact.
- **Write**: `seq = max(existing)+1`, written to the *lower-seq* copy, so the most
  recent good record survives until the new write completes. The whole sector
  is read back after programming and must match byte for byte; otherwise the
  write fails with `ERR_FLASH`. The RP2350 ROM flash routines return no status,
  so this read-back is how a write-protected or failing chip is noticed.
- CRC-32 (ISO-HDLC) over everything preceding the CRC.
- The schema `version` is **2**. v1 (which stored the Argon2 salt in the config
  record) is rejected by the version check.

### Trusted-time-floor payload

`floor_unix_seconds (i64, big-endian) | allowance_seconds (u32, big-endian)`.
A record holding only the 8-byte floor (written by earlier firmware) loads with
a full allowance.

The floor is the latest time the device can vouch for itself. It starts at an
anchor (the first time ever set, or a re-anchor with GPIO15 held low during
reset) and then advances with measured uptime, never with host-supplied time.
After a reboot the first `setTime` must be within 15 minutes of it. That first
set may also pull the floor forward toward the host's time, to cover the
downtime the device could not measure, but only out of the allowance: at most
900 s, refilled at 900 s per day of uptime, and only in steps of at least 60 s.

Page 0 of the record's sector holds the record. The rest of the sector is a
bit-clear tick log, like the PIN counter: each byte that has left `0xFF` is
60 s of uptime measured since the record was written. A tick is a one-byte
program, so the floor is saved every minute (at the next request) without
erasing anything. The record is rewritten only when the allowance is used or
the 3840-tick log fills (~2.7 days of uptime).

### DeviceConfig payload

`mode (u8: 0=dev,1=prod) | argon2 m_cost (u32, KiB) | t_cost (u32) | parallelism
(u8) | max_retries (u8) | wipe_on_lockout (u8) | fw_version[3]`.

### KeyBlob payload

`type (u8) | aead_nonce[12] | pubkey[P] | ciphertext[S] | aead_tag[16] | salt[16]`,
where `type` names both the key algorithm and the wrap:

| Type | Key | Wrap | `pubkey` (P) | `ciphertext` (S) | Record |
| --- | --- | --- | --- | --- | --- |
| 5 | ECDSA P-384 | dev KEK | 97: uncompressed SEC1 point `04 ‖ X ‖ Y` | 48: private scalar | 190 B |
| 6 | ECDSA P-384 | PIN KEK | 97 | 48 | 190 B |
| 3 | Ed25519 (earlier firmware) | dev KEK | 32 | 32: seed | 109 B |
| 4 | Ed25519 (earlier firmware) | PIN KEK | 32 | 32 | 109 B |

The parser requires the exact length the type implies. Current firmware writes
only types 5 and 6. It still reads an Ed25519 record (3 or 4) byte for byte as
earlier firmware wrote it, so an upgraded device can verify its PIN, change it
and rotate the key, but it never signs with an Ed25519 key (see
[PROTOCOL.md](PROTOCOL.md), `ERR_LEGACY_KEY`).

- `pubkey` is stored **in the clear** so `getPublicKey` works while locked.
- `ciphertext` is the CA secret, AEAD-sealed with ChaCha20-Poly1305. On unlock
  the device checks that the secret produces `pubkey` and refuses the key if
  not.
- `salt` is the Argon2 salt that derives the prod KEK. Dev wraps don't use it
  and fill it with random bytes (blobs written by older firmware hold zeros). It
  lives **in the key record, not the config**, so a PIN rotation rewrites a
  single atomic record: the wrapped secret and the salt needed to unwrap it can
  never be torn apart across a power loss (which previously could strand the CA
  key under a salt the active config no longer held).
- AEAD AAD = `type ‖ pubkey`, so a blob cannot be presented under a different
  algorithm or wrap type, or paired with a different public key. For an
  Ed25519 record this is the same AAD earlier firmware used. A tampered `salt`
  simply yields the wrong KEK, so the AEAD tag check fails.
- Types 1/2 were the earlier v1 wraps without the OTP binding; the parser
  rejects them.

## OTP allocation (on-die, 64 pages × 64 ECC rows × 16 data bits)

| Rows (ECC space)  | Page | Name                                                                                                                                      | Written by                                 |
| ----------------- | ---- | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `0x000–0x003`     | 0    | CHIPID (factory) — feeds `unique_id()` / the `serial` field                                                                               | factory                                    |
| `0x040`           | 1    | CRIT1: `SECURE_BOOT_ENABLE` bit0, `DEBUG_DISABLE` bit2, `GLITCH_DETECTOR_ENABLE` bit4, `GLITCH_DETECTOR_SENS` bits5–6 (raw, 8× redundant) | picotool, production runbook               |
| `0x048` / `0x04B` | 1    | BOOT_FLAGS0 (`DISABLE_BOOTSEL_USB_PICOBOOT_IFC`) / BOOT_FLAGS1 (`KEY_VALID`)                                                              | picotool, production runbook               |
| `0x080–0x08F`     | 2    | BOOTKEY0 = SHA-256 of the secp256k1 boot public key                                                                                       | picotool via the seal-generated OTP JSON   |
| `0xF00–0xF11`     | 60   | **device secret, slot B (fallback)**: rows 0–15 secret (32 B), row 16 marker `0xA5C3`, row 17 void `0xDEAD`                               | firmware, first boot                       |
| `0xF40–0xF51`     | 61   | **device secret, slot A (primary)**: same layout                                                                                          | firmware, first boot                       |
| `0xFF9` / `0xFFB` | 63   | PAGE60_LOCK1 / PAGE61_LOCK1 = `0x3D3D3D`                                                                                                  | firmware, right after a verified provision |

### Device-secret lifecycle (`hsm-fw/src/otp_secret.rs`)

- **First boot**: 32 bytes drawn through the health-checked, SHA-512-conditioned
  DRBG (never raw TRNG); each ECC row written and read-back-verified; the
  validity marker written **last** so a torn provisioning never looks valid;
  then the page hard-locked. A failed slot is voided (`0xDEAD`) and the
  fallback page used — worst case wastes 2 of 64 pages, never bricks.
- **Hard lock** (`PAGEn_LOCK1 = 0x3D3D3D`, 3-byte majority): byte `0x3D` =
  Secure **read-only**, Non-secure **inaccessible**, Bootloader
  **inaccessible**. picotool/PICOBOOT can never read or write the page again.
- **Every boot**: the secret is copied to RAM, then the page's `SW_LOCK`
  register is set to inaccessible (writes OR — can only tighten) until the next
  reset, so even secure-world code cannot re-read the page mid-session.
- **Fail closed**: no valid slot ⇒ `device_secret()` errors, every KEK
  operation returns `ERR_INTERNAL`, and `status` reports `otpSecret: false`.

## Key wrapping

- **dev**: `KEK = HKDF-SHA256(OTP secret, info = "usbhsm-dev-kek-v2")`. At rest
  this is as strong as the OTP secret; possession of a running device still
  equals signing (dev mode has no PIN by design).
- **prod**: `KEK = HKDF-SHA256(salt = OTP secret, ikm = Argon2id(PIN, salt16,
  m = 256 KiB, t = tuned, p = 1), info = "usbhsm-prod-kek-v2")`. PIN correctness
  *is* the AEAD tag check — no separate verifier exists that would offer a
  faster brute-force oracle. An offline attacker with a flash dump but no OTP
  secret has nothing to grind against.

## PIN attempt counter

The `PIN_COUNTER` sector is a bit-clear tick log: erased (`0xFF`) means zero
attempts; each attempt programs the next byte toward `0x00`. A correct unlock
erases the sector. A byte counts as a used attempt as soon as it leaves `0xFF`,
so a half-completed (power-glitched) tick still counts — **fail-closed**. The
tick is written and then read back *before* the KEK is derived: if the count did
not advance (a write-protected sector, a lost program), `unlock` fails with
`ERR_FLASH` and no PIN is checked. A glitch during verification therefore always
costs an attempt; it cannot be used to brute-force the PIN for free. Up to 4096 attempts fit per erase, far above any sane `max_retries`.

The exponential backoff between attempts (`min(250 ms·2^n, 30 s)`) is enforced
as a non-blocking gate. Each failure sets an absolute monotonic deadline; on
boot, a nonzero persisted count conservatively reconstructs the matching delay
from that boot's zero point. This keeps responses fast and prevents both long
uptime and power cycling from skipping a required wait.

NOR note: every tick for counts < 256 lands in page 0, programmed incrementally
(only ever clearing fresh bits, never re-programming a byte). The W25Q-class
flash permits this.
