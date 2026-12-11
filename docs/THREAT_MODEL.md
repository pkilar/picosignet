# Threat model

`PicoSignet` moves the SSH CA trust anchor from an AWS Nitro Enclave onto a physical
RP2350 key. The RP2350 provides a **hardware TRNG, signed boot, on-die OTP with
per-page access control, and voltage-glitch detectors** — this document states
what the design does with each, and just as plainly what it still does not
protect against.

## Asset

The ECDSA P-384 CA private key (a 48-byte scalar). It is generated on-device and
only ever exists off-device as ciphertext. Compromise of this key lets an
attacker mint SSH user certificates trusted by every server that trusts the CA.

### Key algorithm

The CA key is ECDSA over NIST P-384 with SHA-384 (`ecdsa-sha2-nistp384`).
Earlier firmware used Ed25519. NSA's December 2026 cybersecurity advisory
"Immediate Actions to Push Toward Post-Quantum" flags EdDSA and every elliptic
curve other than P-384 and P-521, and names RSA-3072 or P-384 as the base for
roots of trust in the meantime; an SSH CA is such a root. P-384 with SHA-384 is
also the CNSA 1.0 signature suite, and OpenSSH and `golang.org/x/crypto/ssh`
verify `ecdsa-sha2-nistp384` certificates. Neither curve resists a large
quantum computer: the advisory's end state is ML-DSA-87 (CNSA 2.0), which this
firmware does not implement.

ECDSA, unlike Ed25519, needs a fresh secret nonce for every signature, and a
repeated or biased nonce gives away the key. The firmware derives it the RFC
6979 way from the key and the message, with 48 bytes of DRBG output mixed in:
a failed DRBG still yields a sound nonce, and two signatures of the same data
use different nonces.

A key record written by earlier firmware still loads, so an upgraded device can
verify its PIN and rotate to P-384, but the firmware never signs with an
Ed25519 key or serves its public key (`PROTOCOL.md`, "Ed25519 CA keys from
earlier firmware").

## Security architecture in one paragraph

A 32-byte **device secret** is generated on first boot from the health-checked
TRNG and burned into an on-die OTP page that is then permanently locked:
secure firmware may read it, the bootloader/picotool may not, and nobody can
ever write it again. At every boot the firmware copies it to RAM and SW-locks
the page until the next reset. Both wrapping keys are bound to it — dev:
`HKDF(OTP secret)`; prod: `HKDF(salt = OTP secret, ikm = Argon2id(PIN))` — so
the AEAD-sealed key stored in external QSPI flash is cryptographically tied to
this physical chip. Production devices additionally burn `SECURE_BOOT_ENABLE`
so only firmware signed with the project boot key ever runs (see
`PROVISIONING.md`), and the voltage-glitch detectors are armed at every boot
(optionally force-armed from boot ROM).

## Protected against

- **Remote / software attackers.** The private key never crosses USB. Only
  signed certificates and the CA *public* key are emitted. A compromised host
  can ask the device to sign, but cannot extract the key. Blast radius is
  bounded by short certificate validity (≤24 h) and host-side
  authorization/audit.
- **Flash chip-off / dump — both modes.** The QSPI flash is external and always
  dumpable, but a dump alone is now useless: the KEK is bound to the OTP device
  secret inside the RP2350 die. There is nothing to brute-force offline without
  first extracting the OTP secret from the chip — so offline Argon2id PIN
  grinding against a flash image is impossible, and even dev mode resists
  at-rest capture.
- **Stolen production device.** Signing requires the PIN. PIN correctness is
  the AEAD tag check (no faster oracle); each *online* guess costs a full
  Argon2id pass (m = 256 KiB, t = 23 by default: ≈1 s on-device, fixed at
  init). `factoryReset` and `rebootBootloader` require the same PIN once a
  device is `prodLocked`/`prodReady`, and so does replacing the key with
  `generateKey` (`force`) on an unlocked one; forgotten-PIN recovery requires
  GPIO15 held low during reset. `lockedOut` accepts only that boot-latched physical
  recovery, never another PIN guess. USB possession alone cannot destroy the
  CA key or force the device into the USB bootloader.
- **Online PIN brute force.** The retry counter is persisted *before* each
  verification (anti power-glitch), failures back off exponentially
  (`min(250 ms·2^n, 30 s)`), and the device locks out after `maxRetries`
  (default 10), optionally wiping the key. Lockout survives reboot; only
  `factoryReset` (key destruction) escapes only through physical recovery after
  lockout. The backoff is a non-blocking absolute monotonic deadline set at the
  actual failure time and reconstructed conservatively from the persisted
  count after boot, so neither long uptime nor power-cycling skips a wait.
- **Malicious firmware reflash (production, after the P4 burn).** With
  `SECURE_BOOT_ENABLE` burned, the bootrom refuses any image not signed with
  the project boot key. An attacker can no longer flash key-exfiltrating
  firmware and wait for a legitimate unlock. Before the burn, `rebootBootloader`
  requiring the PIN (see above) also narrows who can force a device into the
  bootloader in the first place — not just whoever can reach the BOOTSEL
  button, but whoever can reach it and prove PIN knowledge or boot with the
  physical recovery strap held low.
- **Power-glitch retry-counter bypass.** A tick that is interrupted mid-program
  still counts, and the tick is read back from flash before the KEK is derived:
  if the count did not advance (a glitched program, or flash block-protect bits
  set by someone with access to the chip), the attempt is refused with
  `ERR_FLASH` before any PIN check. Glitching costs an attempt rather than
  granting a free one.
- **Voltage fault injection (raised bar).** The glitch detectors are armed and
  config-locked at every boot (sensitivity 2/3); a trigger hard-resets the
  switched-core power domain with no software in the loop. `status` reports
  `glitchArmed` and whether the last reset was a glitch trigger. Production
  provisioning can force-arm them from boot ROM (`CRIT1.GLITCH_DETECTOR_*`).
- **Blob/config tampering & swapping.** The AEAD AAD binds the wrapped key to
  its algorithm, wrap type and public key, and on unlock the key must produce
  the stored public key or the device refuses it. A/B records are CRC-protected
  with sequence numbers. Legacy v1 key blobs (the earlier wrap format without the OTP
  binding) are rejected outright.
- **Entropy failure at key generation.** Raw TRNG output (hardware
  post-processing bypassed on purpose) is health-checked (repetition-count +
  adaptive-proportion) before seeding/keygen; a stuck or grossly biased source
  yields `ERR_ENTROPY` and refuses to generate a key. The checks use fixed
  cutoffs and the source has had no SP 800-90B entropy assessment, so they do
  not prove full entropy from a source that looks alive; each seed instead
  conditions 1024 raw bytes, four times the seed size at 1 bit per byte. The OTP device secret itself is
  drawn through the same checked, SHA-512-conditioned path.

## NOT protected against

- **The pre-burn window.** Until `SECURE_BOOT_ENABLE` is burned (production
  stage P4), *any* firmware runs as "secure" and could read the OTP secret
  before our lock-on-boot lands. Development devices therefore get chip-off
  protection but **not** malicious-reflash protection. This is the explicit
  trade for keeping dev boards freely reflashable; the production runbook
  closes it.
- **Determined silicon-level attackers.** The RP2350 security model has been
  publicly dented: the 2024 hacking challenge and follow-up work demonstrated
  OTP secret extraction via voltage/EM fault injection and laser probing
  (e.g. the USB-bootloader glitch and IOActive's laser work). The glitch
  detectors raise the cost of the voltage-glitch class; they do not stop a lab
  with a decapping bench. This is a hobby-grade die, not a certified secure
  element — treat the OTP binding as a strong deterrent, not an absolute. A
  glitch during signing is a separate risk: one faulted ECDSA signature can
  give away the CA key. Each certificate signature is therefore verified
  against the CA public key recorded at key generation before it leaves the
  device, and a signature that fails is withheld. Hedged nonces also mean the
  device never signs the same data twice with one nonce, which the attacks that
  compare a correct and a faulted signature of one message rely on.
- **Host compromise while unlocked.** Once a production device is unlocked, a
  compromised host can request signatures until it is re-locked or unplugged.
  Mitigate with short validity, host-side rate limiting and audit, and locking
  the device when idle (`picosignet lock`). `setTime` cannot be abused to
  widen this window: it is bounded by an immutable monotonic boot anchor and a
  persistent cross-reboot floor that advances with measured uptime. Rebooting
  does not help either: a host that lies about the time can move the floor
  ahead of real time by at most the drift allowance (900 s, plus 900 s per day
  of uptime), so it cannot pre-mint certificates dated far outside their true
  issuance window. It can still request certificates at the *actual* current
  time for as long as it holds an unlocked session.
- **Whoever can reach the bridge.** Anyone who can connect to a signer
  listener can request certificates while the device is unlocked. The default
  listener is `vsock:5000`, which every guest VM on a hypervisor host can
  reach, and a non-loopback `tcp:` listener is reachable from any host that
  can route to it. The bridge logs a startup warning for both but does not
  refuse them (vsock is the enclave contract); restrict them with the
  hypervisor or a firewall. It warns again, more strongly, when such a
  listener is marked `+mgmt`, or when a `+mgmt` unix socket is writable by
  group or others: the protocol is plaintext, so PINs would cross that link in
  the clear. Management is off on every listener unless marked
  `+mgmt`; the packaged management socket lives in the unit's 0750
  `RuntimeDirectory`, owned by the service's dynamic user, so in practice only
  root reaches it. Network clients see device failures only as
  `device unavailable`, without device paths or driver errors.
- **RAM scraping by code already running on the device.** The OTP secret and
  (while unlocked) the CA private key live in SRAM. With secure boot burned, "code
  already running" means our signed firmware — but a signing-key compromise or
  a firmware bug is still game over. Keep the boot key offline. To keep what
  a later memory disclosure could find small, PINs are wiped from the USB
  packet, the request line and the parsed request once handled, the
  Argon2id working memory is wiped after each derivation, and the DRBG is
  re-keyed right after it produces the CA key, so a locked device does not
  still hold that key in its generator state. The wiping is best effort, not
  complete: a PIN written with JSON escapes passes through the decoder's
  scratch buffer, a request that fails to parse after its PIN field drops
  that field unwiped, the HKDF state behind each KEK derivation is freed
  as it is, and the last USB packet stays in the controller's endpoint
  buffer until the next one overwrites it.
- **Possession of an unlocked/dev device.** Dev mode signs for whoever holds
  it; that is its purpose. Production mode re-locks on USB reset, suspend and
  de-configuration, and when the host closes the serial port (DTR falling
  edge), so an unlock lasts only while one process (normally the bridge) keeps
  the port open, and a request half-sent by the previous opener is discarded.
  On a panic or a processor fault the firmware re-applies the OTP page locks
  and resets the chip, so a production device boots locked instead of halting
  with the key in RAM; a panic during boot therefore shows up as a reset loop.
  It also drops the key before rebooting into the USB bootloader.
- **PIN-counter rollback by flash chip-off (bounded).** The retry counter
  lives in external flash; an attacker who desolders and rewrites it can reset
  the *online* attempt budget — but each attempt still costs a full Argon2id
  pass against an OTP-bound KEK on the real device, with backoff. The lockout
  is a rate limiter, not the cryptographic boundary.
- **Config rewrite by flash chip-off (bounded, by design).** The config record
  (mode, Argon2id cost, `maxRetries`, `wipeOnLockout`) carries a CRC, not a
  MAC. Someone who rewrites the flash can raise `maxRetries` or clear
  `wipeOnLockout`, which buys the same extra online guesses as rolling the PIN
  counter back (above) and nothing more. They cannot lower the Argon2id cost or
  switch a production device to dev mode to skip the PIN: the key blob is
  wrapped under a KEK derived with the stored parameters and the OTP secret,
  with its key type, wrap type and public key as AEAD associated data, so any such edit
  only makes the key fail to unwrap. A MAC would need a key the attacker
  cannot read, which on this hardware is the same OTP secret, and would add
  no protection beyond that.
- **Supply-chain / board-level implants.** Out of scope.
- **Wall-clock knowledge after power loss.** The device has neither a
  battery-backed RTC nor authenticated external time. The persistent floor
  prevents reboot-based arbitrary reset, but it cannot tell downtime from a
  host pushing time forward, so it absorbs at most the drift allowance per
  reboot. Downtime beyond what the allowance covers (more than about 15 minutes
  in a day) makes the first `setTime` fail until GPIO15 physical recovery
  re-anchors.

## Deliberately out of scope (and why)

- **TrustZone secure/non-secure partitioning.** The firmware runs as a single
  Secure-world image. The enforced boundary in this design is *secure boot +
  OTP page permissions vs. the (non-secure) bootloader and PICOBOOT* — there is
  no untrusted code on the device to wall off, so an S/NS split would add an
  unmaintained trust boundary with nothing behind it.
- **Encrypted boot.** The firmware is open source; the image holds no secrets
  (the key material is in OTP and wrapped flash records). Nothing to hide.
- **RCP (redundancy coprocessor) hardening.** Used by the pico-sdk's secure
  boot path; no usable Rust toolchain support today. Revisit if it lands.

## Trust assumptions

- The provisioning workstation is trusted at `init`/`generateKey` time (it sees
  the PIN you type and the CA public key, never the private key).
- The boot signing key (`keys/PicoSignet-boot.pem`) is generated and stored
  offline; after the P4 burn it is the root of the device's code-integrity
  story (and losing it bricks updates).
- The USB host is trusted to the extent that it can request signatures; it is
  not trusted with key material (which it never receives).

## Recommended posture

- Production mode + a strong passphrase for any device that leaves a controlled
  environment; run the full provisioning runbook (P1–P4, and P5 hardening as
  appropriate) on production units.
- `wipeOnLockout` enabled where re-provisioning is acceptable and key
  confidentiality outweighs availability.
- Short certificate validity and host-side authorization/audit (cerberus
  `ssh-cert-api` already provides Kerberos + Casbin).
- Treat the device as single-purpose: do not run other firmware on it.
- Keep two offline copies of the boot signing key; verify them before P4.
