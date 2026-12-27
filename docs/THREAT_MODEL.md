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
the page until the next reset. Three keys are derived from it. Both wrapping
keys — dev: `HKDF(OTP secret)`; prod: `HKDF(salt = OTP secret, ikm =
Argon2id(PIN))` — so the AEAD-sealed key stored in external QSPI flash is
cryptographically tied to this physical chip. And a record key, with which
every config, key and time-floor record in flash carries an HMAC-SHA-256 tag,
so those records cannot be forged by someone who can only write the flash.
Production devices additionally burn `SECURE_BOOT_ENABLE` so only firmware
signed with the project boot key runs (see `PROVISIONING.md`), and the
voltage-glitch detectors are armed at every boot (optionally force-armed from
boot ROM).

Everything below rests on one chain: the key is safe while the OTP secret is,
and the OTP secret is safe while only the project's firmware can run as secure
code on the chip. That second half is not secure boot alone. It also needs the
three unused boot-key slots invalidated and the debug port disabled, which is
why provisioning stage P4 burns all three, in that order, and reports a unit
that lacks any of them as not locked down.

## Who can do what

The claims in this document are made against these actors. Each one also has
the powers of those above it.

| Actor | What they hold | What they can do | What they cannot do |
|-------|----------------|------------------|---------------------|
| **Signer client** | A connection to a bridge signer listener | Ask for certificates while the device is unlocked: any principal, any extension, up to 24 h. | Send any management command; learn the PIN; get the key; make the device relock, reset or run out of memory. |
| **Management client without the PIN** | A `+mgmt` listener, or the serial port itself | Read status and the public key, run the self-test, lock the device, feed entropy, set the time within the bounds below, and spend PIN attempts until the device locks out (or wipes). On a blank device: initialize it and generate the key, first come first served. On a dev-mode device: everything. | Sign on a locked production device; change the PIN; replace or erase the key; reboot it into the bootloader. |
| **PIN holder** | The above plus the PIN | Unlock, change the PIN, rotate the key, factory-reset, reboot into the bootloader. | Extract the private key. |
| **Recovery-strap holder** | Hands on the board: GPIO15 held low during reset | For that whole boot, without the PIN: factory-reset, reboot into the bootloader, and re-anchor the clock to any plausible date. On a dev-mode device also replace the key. | Unlock, sign with, or rotate the existing production key: a recovery boot never loads a CA key. Hide: `status` reports `physicalRecovery`. |
| **Flash writer** | Hands on the board and a USB cable (BOOT button, then picotool) until PICOBOOT is disabled; a soldering iron after that | Roll back the PIN counter. Erase the time floor or move it forward through its tick log. Put back an earlier copy of this device's own records, if they made one: an old PIN, an old CA key, an old config. Erase everything. | Forge a config, key or time-floor record. Make a locked device report a public key it did not generate. Unwrap the key without both the OTP secret and the PIN. |
| **Lab attacker** | Fault-injection or decapping equipment | Extract the OTP secret from the die (demonstrated publicly on this chip). | Nothing is assumed safe from this actor except what the PIN's entropy still protects. |

## Protected against

- **Key extraction over USB or the bridge.** The private key never crosses
  USB. Only signed certificates and the CA *public* key are emitted. A
  compromised host can ask the device to sign, but cannot extract the key.
  Blast radius is bounded by short certificate validity (≤24 h) and host-side
  authorization/audit.
- **Management from a signer listener.** A signer listener forwards only the
  four signer requests, and it forwards a line the bridge rebuilt from what it
  parsed, never the client's bytes. The device accepts only a JSON object with
  exactly one request in it. No spelling of the management key (letter case,
  JSON escapes, duplicates, arrays, several values on a line, a byte-order
  mark, trailing data) reaches a management command through a signer
  listener.
- **Hostile requests.** No signer request makes the device relock, reset or
  exhaust its heap. A request line is at most 16 KiB and a reply at most
  32 KiB, half the size at which the host library gives up on a link. Error
  messages repeat at most 64 bytes of the request, and every length is checked
  before the value is parsed or copied. A test drives several hundred
  worst-case lines through the device under a counting allocator: none needs
  more than 160 KiB of the 384 KiB heap, or more than 64 KiB beside the
  256 KiB Argon2id takes for a command with a PIN. A field the device does not
  know is refused
  at every level of the request, so a misspelled `critical_options` fails the
  request instead of yielding a certificate without the restriction.
  Principals, key IDs and option names are limited in length and may not
  contain control or bidirectional-override characters (`PROTOCOL.md`,
  "Limits").
- **Flash chip-off / dump — both modes.** The QSPI flash is external and always
  dumpable, but a dump alone is useless: the KEK is bound to the OTP device
  secret inside the RP2350 die. There is nothing to brute-force offline without
  first extracting the OTP secret from the chip — so offline Argon2id PIN
  grinding against a flash image is impossible, and even dev mode resists
  at-rest capture. Every path on which the secret cannot be read fails closed:
  the firmware never falls back to a zero or derived value, and a device that
  cannot read its secret reports `storageFault` instead of trusting records it
  cannot check.
- **Forged flash records.** Each config, key and time-floor record ends in an
  HMAC-SHA-256 tag under a key derived from the OTP secret, over the record
  and the name of the pair it belongs to. Someone who can write the flash but
  not read OTP cannot make up a config (mode, retry limit, `wipeOnLockout`,
  Argon2id cost), a key record or a time floor, cannot move a record into
  another pair, and cannot make a locked device report a public key other
  than one this device generated. A record that fails its tag is treated as
  damage, never as "absent": only two erased copies mean that. What the tag
  does not give is freshness, and each record is checked on its own (see
  "What a flash writer can still do").
- **A retired PIN or CA key left in flash.** `changePin`, key rotation and
  `init` write the new key record into both copies and confirm both before
  answering `ok`, so nothing wrapped under the old PIN and no copy of the old
  key remains to fall back to. If the second copy cannot be written the
  command says so, every boot retries the repair, and `selfTest` fails until
  the copies agree.
- **Stolen production device: use and extraction.** Signing requires the PIN.
  PIN correctness is the AEAD tag check (no faster oracle); each *online* guess
  costs a full Argon2id pass (m = 256 KiB, t = 23 by default: ≈1 s on-device,
  fixed at init). `factoryReset` and `rebootBootloader` require the same PIN
  once a device is `prodLocked`/`prodReady`, and so does replacing the key with
  `generateKey` (`force`) on an unlocked one; forgotten-PIN recovery requires
  GPIO15 held low during reset. `lockedOut` accepts only that boot-latched
  physical recovery, never another PIN guess. Without the PIN or the strap, no
  command erases the key, replaces it, or forces the device into the USB
  bootloader. Availability is a different matter: see "Denial of the key"
  below.
- **Online PIN brute force over USB.** The retry counter is persisted *before*
  each verification (anti power-glitch), failures back off exponentially
  (`min(250 ms·2^n, 30 s)`), and the device locks out after `maxRetries`
  (default 10), optionally wiping the key. All five commands that take a PIN
  draw on the same budget, and `unlock` checks the PIN even on a device that
  is already unlocked. An attempt is counted only once the device can check
  it: while the key record or the device secret cannot be read, a PIN costs
  nothing, so a fault cannot turn the owner's correct PIN into a lockout.
  Lockout survives reboot and is left only by `factoryReset` under physical
  recovery, which destroys the key. The backoff is a non-blocking absolute
  monotonic deadline set at the actual failure time and reconstructed
  conservatively from the persisted count after boot, so neither long uptime
  nor power-cycling skips a wait. This bounds an attacker who can only talk to
  the device. It does not bound one who can rewrite the flash (see
  "PIN-counter rollback").
- **Malicious firmware reflash (production, fully provisioned).** With
  `SECURE_BOOT_ENABLE` burned, the bootrom refuses any image not signed with a
  key in a valid boot-key slot. Provisioning stage P4 makes the project key
  the only key that can ever be valid: it refuses unless slot 0 alone is
  valid and holds the fingerprint of the project key, marks slots 1–3 invalid,
  enables secure boot, and disables the debug port, all in one stage. Before
  the burn, `rebootBootloader` requiring the PIN narrows who can force a
  device into the bootloader over USB; it does nothing against someone who can
  press the BOOT button.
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
- **Wrapped-key tampering and swapping.** The AEAD AAD binds the wrapped key to
  its record generation, algorithm, wrap type and public key, and on unlock the
  key must produce the stored public key or the device refuses it. A blob
  wrapped for dev mode does not load on a production config and the reverse.
  Legacy v1 key blobs (the earlier wrap format without the OTP binding) are
  rejected outright.
- **Taking over an unlocked session.** A production device relocks, and drops
  a half-received request, the moment its port is closed, opened again over
  an open port, or the bus is reset, suspended or de-configured. The firmware
  records these as they happen, including while a request is being processed
  or a reply is waiting on the host, and nothing of that request is carried to
  the next opener: an unsent reply is dropped, a pending bootloader reboot is
  cancelled, and input that arrived before the reopen is discarded. An unlock
  therefore lasts only while one process (normally the bridge) keeps the port
  open. See "Possession of an unlocked/dev device" for what is left.
- **Secrets left in RAM by a reset the firmware performs.** A panic, a
  processor fault (a stack overflow now faults at a stack limit instead of
  running into the heap) and `rebootBootloader` all zero the whole of SRAM
  from a register-only routine before leaving. Panic and fault then reset the
  whole chip through the watchdog, which also reloads the OTP page locks, so
  the device comes back `prodLocked` and able to read its secret.
  `rebootBootloader` drops the CA key, the wrapping key and the record key in
  every mode before the wipe.
- **Entropy failure at key generation.** Raw TRNG output (hardware
  post-processing bypassed on purpose) is health-checked (repetition-count +
  adaptive-proportion) before seeding/keygen; a stuck or grossly biased source
  yields `ERR_ENTROPY` and refuses to generate a key. The checks use fixed
  cutoffs and the source has had no SP 800-90B entropy assessment, so they do
  not prove full entropy from a source that looks alive; each seed instead
  conditions 1024 raw bytes, four times the seed size at 1 bit per byte. The
  OTP device secret itself is drawn through the same checked,
  SHA-512-conditioned path.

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
  the device when idle (`picosignet lock`). There is no idle timeout on the
  device: it stays unlocked for as long as the port stays open. The bridge can
  bound how long one client holds a connection (`--max-conn-lifetime`, off by
  default). `setTime` cannot be abused to widen the window far: it is bounded
  by an immutable monotonic boot anchor and a persistent cross-reboot floor
  that advances with measured uptime. A host that lies about the time can move
  the *floor* ahead of real time only out of the drift allowance (900 s,
  refilled at 900 s per day of measured uptime, spent only by the first
  `setTime` after a reboot), and no `setTime` puts the *clock* more than
  900 s ahead of the floor. A lying host therefore gets 30 minutes ahead of
  real time at once, and 15 minutes more for each day it keeps the device
  running before rebooting it. It can still request certificates at the
  *actual* current time for as long as it holds an unlocked session.
- **What the device is asked to sign.** The device signs whatever a
  well-formed signer request describes: it does not know which principals a
  caller is entitled to. Authorization is entirely the job of the service in
  front of it. The device checks form only: lengths, character classes, known
  fields, and that the request can be encoded as a certificate.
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
- **Whoever can open the serial port.** The serial port is the management
  interface, with no listener in between. The packaged udev rule grants it to
  the logged-in seat user. On the bridge host that user can do everything the
  "management client" row lists, and can take the port over from the bridge.
  Where the system lets a second process open the port while the bridge holds
  it, that open relocks the device, so this is a way to interrupt signing, not
  to inherit an unlocked session.
- **Denial of the key.** The design protects the key's secrecy, not its
  availability. Anyone who can send `unlock` (the serial port, or a `+mgmt`
  listener) can spend the retry budget with wrong PINs: after `maxRetries`
  the device is locked out for good, and with `wipeOnLockout` the key is erased.
  The only way out of lockout is a factory reset, which also destroys the key.
  A flash writer can erase the key outright. Keep the means to re-issue trust
  (a rotation plan for `TrustedUserCAKeys`), because there is no key backup by
  design.
- **A blank device belongs to whoever initializes it.** `init`,
  `generateKey` and the first `setTime` are accepted from the first caller.
  After provisioning, check that `status` reports the mode you asked for and
  record the CA public key's fingerprint. `picosignet init` no longer picks a
  mode for you: it needs `--dev` or `--prod`.
- **A substituted device.** The host does not authenticate the device.
  `--serial` selects a unit by its USB serial string, which any USB gadget can
  copy. A look-alike plugged in place of the real unit receives the PIN typed
  into `picosignet unlock`. Its certificates will not verify against the real
  CA, but the PIN is then known to whoever planted it.
- **RAM scraping by code already running on the device.** The OTP secret and
  (while unlocked) the CA private key live in SRAM. With secure boot burned, "code
  already running" means our signed firmware — but a signing-key compromise or
  a firmware bug is still game over. Keep the boot key offline. To keep what
  a later memory disclosure could find small, PINs are wiped from the USB
  packet, the request line and the parsed request once handled, the
  Argon2id working memory is wiped after each derivation, and the DRBG is
  re-keyed right after it produces the CA key and again at intervals, so a
  locked device does not still hold that key in its generator state. The
  wiping is best effort, not complete: a PIN written with JSON escapes passes
  through the decoder's scratch buffer, a request that fails to parse after
  its PIN field drops that field unwiped, the HKDF state behind each KEK
  derivation is freed as it is, and the last USB packet stays in the
  controller's endpoint buffer until the next one overwrites it. The copy of
  the OTP secret and the record key derived from it are held for the whole
  uptime.
- **Possession of an unlocked/dev device.** Dev mode signs for whoever holds
  it; that is its purpose. For production mode, what "Taking over an unlocked
  session" leaves is this:
  - One packet (up to 64 bytes) of a reply that the USB controller had
    already accepted when the port was lost can still be delivered to the
    next opener. It is a fragment of a reply to the previous opener's
    request; the device behind it is already locked.
  - Relocking on close depends on the host telling the device: Linux drops
    DTR on close by default (HUPCL), and raises it again on open, which the
    device also treats as a new opener. A host stack that does neither leaves
    only the bus events.
  - A reset by the BOOT/RUN buttons or a power cycle goes through none of this
    code; the next boot starts locked.
- **SRAM after a reset the firmware does not perform.** Pressing RUN, or
  holding BOOT while resetting a running unit, skips the firmware altogether,
  so nothing wipes SRAM first. Whether the bootloader lets a USB host read
  that SRAM on a locked-down unit has not been verified; until it is, assume
  that someone with the buttons and an unlocked or dev-mode device can read
  the CA key, and that from any running device they can read the OTP secret
  (which, with a flash dump, moves PIN guessing offline). The firmware's own
  wipe does not reach the USB controller's packet buffers, which hold the
  last 64 bytes received and sent: the end of a request with a PIN in it, if
  that was the last one.
- **PIN-counter rollback by a flash writer (bounded only by the PIN).** The
  retry counter lives in external flash. Rewriting it does not take a
  soldering iron: until PICOBOOT is disabled, the BOOT button and
  `picotool erase` reach every data sector. Erasing the counter sector
  resets the attempt budget and the backoff, so lockout and `wipeOnLockout`
  never trigger. Each guess still costs a full Argon2id pass against an
  OTP-bound KEK on the real device, plus the trip through the bootloader: a
  few seconds per guess with a simple fixture. At that rate a 4-digit PIN
  falls in hours and a 6-digit PIN in about a month. The counter is a log of
  cleared bits and cannot carry a tag; a tagged counter could be replayed as
  a whole image anyway. The lockout is a rate limiter against USB-only
  attackers; against a physical holder the PIN's entropy is the whole defence.
- **What a flash writer can still do.** The record tags stop forgery, not
  replay or erasure:
  - *Put an earlier image back.* A tag shows that this device wrote a record,
    not that it is the latest. Someone who copied the flash while an earlier
    PIN or CA key was in force can write that copy back, and the device then
    accepts the earlier PIN, or serves and signs with the earlier CA key.
    Changing a PIN therefore does not lock out a former PIN holder who took a
    flash copy; removing the old CA key from `TrustedUserCAKeys` does. Closing
    this needs a counter the attacker cannot rewind, which on this hardware
    means OTP bits. It is not implemented.
  - *Pair records from different times.* The config and the key are separate
    records and neither names the other. A key record can be put beside a
    config the same device wrote at another time: an earlier one, or one it
    writes after the attacker erases config and key and runs `init` with a
    mode, retry limit and wipe setting of their choice, with the old key
    record written back afterwards. This gives no use of the key. It still
    opens only with the PIN it was wrapped under, and a production key never
    loads under a dev config or the reverse, because the wrap type is part of
    what the key's AEAD authenticates. What changes is the retry limit and
    the wipe setting, which a flash writer defeats anyway by erasing the
    counter, and what `status` reports as the mode.
  - *Choose the date.* Erasing both time-floor copies makes the next boot
    trust the first `setTime` for any date from 2023 to a century ahead, and
    the uptime log behind the floor record is not tagged, so the floor can
    also be moved forward in steps. An unlocked device then signs
    certificates dated there. The recovery strap grants the same re-anchor to
    anyone with hands on the board, so the floor is a defence against a lying
    host, not against a physical holder.
  - *Erase or damage records.* That costs availability: the key is gone, or
    the device reports `storageFault` and waits for a factory reset under
    physical recovery.
- **Records written by earlier firmware.** Until a device has been unlocked
  once on this firmware, its records are the CRC-only version 2 kind, which
  anyone who can write the flash can forge. The firmware reads them only where
  a pair holds no authentic record, reports `legacyRecords` in `status`,
  serves no public key from an unverified key record, and rewrites everything
  as authenticated records at the first successful unlock (dev mode: at boot).
  It cannot tell whether the config or the time floor were altered before
  that, and it signs them as it finds them. A config whose Argon2id cost or
  retry limit no firmware writes is refused as damage, so a planted one
  cannot make a PIN check run out of memory, run for hours or lock the device
  out at the first attempt. While the firmware is built with
  the `legacy-v2-records` feature (the default), a flash writer who kept a
  version 2 copy of a device's key record can also return the device to that
  state. Build without the feature once no device reports `legacyRecords`
  (`FLASH_LAYOUT.md`, "Version 2 records").
- **The recovery strap.** A boot with GPIO15 held low is authorized for its
  whole uptime, for every later opener of the port, including a `+mgmt`
  network client: factory reset, reboot into the bootloader, and a clock
  re-anchor. `status` reports `physicalRecovery`, the host tools warn about
  it, and such a boot never unlocks or signs, so a jumper left in place shows
  up as a device that will not work rather than one that is silently open.
  The strap cannot be set by software.
- **Supply-chain / board-level implants.** Out of scope.
- **Wall-clock knowledge after power loss.** The device has neither a
  battery-backed RTC nor authenticated external time. The persistent floor
  prevents reboot-based arbitrary reset, but it cannot tell downtime from a
  host pushing time forward, so it absorbs at most the drift allowance per
  reboot. Downtime beyond what the allowance covers (more than about 15 minutes
  in a day) makes the first `setTime` fail until GPIO15 physical recovery
  re-anchors.

## Known gaps

These are limits of the current code, not of the design. Each should
disappear from this list with its fix.

1. **Nothing in this document has been confirmed on a board.** See the next
   section. The firmware changes behind "Taking over an unlocked session" and
   "Secrets left in RAM" are tested on the host against the real USB stack
   and by reading the disassembly, not on hardware.
2. **One packet of a reply can reach the next opener** (described under
   "Possession of an unlocked/dev device").
3. **An interrupted factory reset needs the strap to finish.** The key is
   erased first. If power is lost before the config is erased, the device is
   a production device without a key: no PIN can be checked, so only a
   factory reset under physical recovery completes the job.
4. **A first write that is cut short leaves a fault, not a blank device.**
   A torn first record on an otherwise blank pair is damage, and damage is
   never read as "absent". The way out is the same factory reset under
   physical recovery.
5. **Replay of a device's earlier records** (described under "What a flash
   writer can still do") has no countermeasure.

## Assumptions not verified on hardware

The simulator and the test suites exercise the protocol, the state machine
and the firmware's USB session logic, not the chip. These points come from
reading the firmware, the vendor documentation, the HAL and SDK source and the
disassembly, and none has been confirmed on a board:

- That the watchdog reset the panic and fault handlers end in resets the
  whole chip, OTP software locks included, and that the device then boots and
  reads its secret. That SRAM reads back as zeros after each of the three
  wiping exits.
- That a stack overflow faults at the stack limit and resets, instead of
  hanging.
- The session behaviour on a real host: relock on close, on reopen, on
  suspend and on driver unbind, and that a reply ending exactly on a packet
  boundary is still delivered at once.
- Whether the USB bootloader lets a host read SRAM, and write or erase the
  data sectors, on a unit with secure boot enabled; and whether UF2
  mass-storage downloads can still write those sectors once PICOBOOT is
  disabled.
- The provisioning script against a real `picotool` and a real chip. Its
  tests run it against a stand-in that models the OTP rows; the first run of
  the changed P4 should be on a board you can afford to lose.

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
  not trusted with key material (which it never receives). It is trusted for
  availability and, within the bounds above, for time.
- The service in front of the bridge decides who may have which certificate.
  The device and the bridge enforce none of that.
- The device in the port is the device you provisioned. Nothing in the
  protocol proves it.
- The CA public key you distribute was read from the device when it was
  generated, and its fingerprint was recorded then. A key read later from the
  real device is one that device generated, but it may be an earlier one that
  someone put back.

## Recommended posture

- Production mode for any device that leaves a controlled environment, with a
  passphrase, not a numeric PIN: at least four random words or ten random
  letters and digits (about 50 bits). Anyone holding the board can guess
  without limit (see "PIN-counter rollback").
- Run the full provisioning runbook on production units: P1–P4. P4 is the
  lockdown and none of it is optional. From P5, disable PICOBOOT if you can
  accept that firmware updates then need the recovery path the runbook
  describes; it is what turns "flash writer" from a USB cable into a
  soldering iron. Units provisioned with the earlier script need P4 run again
  (`PROVISIONING.md`, "Units provisioned with the earlier script").
- After upgrading firmware, unlock each device once and check that `status`
  no longer reports `legacyRecords`. Then build the firmware without the
  `legacy-v2-records` feature. A fleet that never ran earlier firmware should
  build without it from the start.
- Record the CA key fingerprint at generation. Compare it before distributing
  the key and after the device has been out of your custody.
- When someone who knew the PIN and could have copied the flash leaves,
  rotate the CA key and remove the old one from `TrustedUserCAKeys`. Changing
  the PIN is enough only against someone who never had the board.
- `wipeOnLockout` enabled where re-provisioning is acceptable and key
  confidentiality outweighs availability. It protects only against a
  USB-only attacker; a flash writer can keep the counter from ever reaching
  the limit.
- Remove the recovery jumper as soon as the recovery is done.
- Keep signer listeners reachable only by the signing service. Keep `+mgmt`
  on a root-only unix socket. Do not give ordinary users a seat on the bridge
  host.
- Lock the device (`picosignet lock`) when signing is not needed; there is no
  idle timeout. Consider `--max-conn-lifetime` on the bridge.
- Short certificate validity and host-side authorization/audit (cerberus
  `ssh-cert-api` already provides Kerberos + Casbin).
- Have a CA rotation plan. The key cannot be backed up, and wrong PINs, a
  factory reset or a flash erase can each take it away.
- Treat the device as single-purpose: do not run other firmware on it.
- Keep two offline copies of the boot signing key; verify them before P4.
