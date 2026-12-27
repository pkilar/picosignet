# Provisioning & deployment

End-to-end setup, from a blank board to `ssh-cert-api` signing through the
device. Target hardware: Waveshare RP2350-One or Tenstar RP2350-USB (both
RP2350A; see "Boards" in the README). The `make` commands below build for the
Waveshare board. For the Tenstar board add `BOARD=tenstar-rp2350-usb` to each
firmware command (`make uf2`, `make uf2-signed`, `make flash-uf2-signed`, ...),
also before a provisioning stage that flashes the signed image.

## 0. Build & flash the firmware

```sh
make uf2
# BOOTSEL flashing: hold BOOTSEL, plug the board in, then either:
cp target/thumbv8m.main-none-eabihf/release/hsm-fw.uf2 /run/media/$USER/RP2350/
# or over picoboot (no drive mount needed):
make flash-uf2
# or, with a debug probe:
make flash
```

The device enumerates as a USB CDC-ACM serial port (`1209:000A`, product
`PicoSignet`), discoverable at `/dev/serial/by-id/*PicoSignet*`. The USB serial number is
the 16-character lowercase hex chip ID, identical to `status.serial`. All `PicoSignet`
commands accept `--port <path>` to override auto-discovery, or `--serial <hex>` to pick
one of several attached devices; with more than one attached and neither flag, discovery
refuses and lists each port with its serial.

**First boot self-provisions the OTP device secret** (see
`FLASH_LAYOUT.md`): the firmware burns a TRNG-generated 32-byte secret into an
on-die OTP page and permanently locks the page against the bootloader and
non-secure access. This is a one-time, per-chip event; `picosignet status` should
show `otp secret: true` from then on. Reflashing the firmware does not touch
it. If an OTP row cannot be read at boot, the secret is unavailable for that
boot (`otp secret: false`, key operations fail) and nothing is voided or
re-provisioned; reboot to retry.

## 1a. Dev mode (no PIN; for development hosts)

```sh
picosignet init --dev         # dev mode
picosignet generate-key       # generate the on-device CA key, prints the public key
picosignet pubkey > cerberus-ca.pub
picosignet status
```

The device is operational immediately on every plug-in. The dev wrapping key is
bound to the OTP device secret, so a flash chip-off dump alone cannot recover
the CA key — but anyone holding the *running* device can sign, and until the
secure-boot burn (below) anyone can also reflash it. Use dev mode where that is
acceptable (see `THREAT_MODEL.md`).

## 1b. Production mode (PIN-protected)

```sh
picosignet init --prod --max-retries 10           # prompts for a PIN twice
# init in prod mode generates the CA key as part of init.
picosignet pubkey > cerberus-ca.pub               # works while locked
picosignet unlock --bridge unix:/run/picosignet/mgmt.sock   # prompts for the PIN
picosignet status --bridge unix:/run/picosignet/mgmt.sock   # state: prodReady
```

A production device **relocks when the host closes the serial port** (the
firmware watches DTR). A bare `picosignet unlock` over the serial port therefore
only lasts until that CLI process exits. To keep the device unlocked, the
process that owns the port must stay running: start the bridge with a local
management listener, then send management commands through it with `--bridge`
(accepts `unix:PATH` or `tcp:HOST:PORT`; exclusive with `--port`):

```sh
picosignet bridge --listen unix:/run/picosignet/mgmt.sock+mgmt,vsock:5000 &
picosignet unlock --bridge unix:/run/picosignet/mgmt.sock
```

With the packaged systemd unit, set `PICOSIGNET_BRIDGE_ARGS` in
`/etc/picosignet/bridge.conf` (see the example there) and run the CLI as root:
the unit runs as a dynamic user and `RuntimeDirectory=picosignet` is created
`0750` owned by that user, so `/run/picosignet/mgmt.sock` is reachable only by
root, which is what you want for a socket that accepts management commands.
Provisioning steps that need the device unlocked (`pubkey` works while locked)
go through the same flag.

Use a strong passphrase. The KEK is bound to the on-die OTP secret, so offline
brute-force of a flash dump is no longer possible — the passphrase budget now
defends against *online* guessing (rate-limited, ≈1 s Argon2id per attempt,
lockout after `--max-retries`) and against an attacker who has also defeated
the chip's OTP protections. Add `--wipe-on-lockout` if you prefer key
destruction over availability after a brute-force attempt. Re-lock when idle
with `picosignet lock`; rotate the passphrase with `picosignet change-pin`.

To change modes later, `picosignet factory-reset` (destroys the key) then `init`
again — there is no in-place dev↔prod switch.

## 1c. Production lockdown: secure boot (IRREVERSIBLE)

Development devices stay freely reflashable. A *production* device should also
refuse to run anything but our signed firmware — otherwise an attacker with
physical access can flash key-exfiltrating firmware and wait for an unlock.
This is a staged, partially **irreversible** process driven by
`scripts/provision_production.sh`; a mistake at the wrong stage bricks the
board, so the script gates every fuse write behind a typed confirmation.

> **First run of a new or changed version of this script: use a sacrificial
> board.** The script's tests (`bash tests/provision/run.sh`) run it against a
> stand-in for `picotool`; they cannot show how real fuses and the boot ROM
> behave.

```sh
make keygen          # one-time secp256k1 boot key -> keys/PicoSignet-boot.pem
                     #   BACK IT UP OFFLINE, TWICE. After P4, losing it
                     #   permanently bricks firmware updates.
make uf2-signed      # signed+sealed UF2 + keys/picosignet-bootkey-otp.json

picosignet reboot-bootloader                  # device into BOOTSEL for each stage
scripts/provision_production.sh P1       # flash SIGNED image; run full HIL
scripts/provision_production.sh P2       # [BURN] boot-key hash (BOOTKEY0)
scripts/provision_production.sh P3       # power-cycle check (nothing burned)
scripts/provision_production.sh P4       # [BURN] mandatory lockdown: spare key
                                          #   slots invalid, SECURE_BOOT_ENABLE
                                          #   (point of no return), debug off
scripts/provision_production.sh P5       # [BURN] optional: glitch-detector
                                          #   force-arm, PICOBOOT disable
```

Every stage requires exactly one RP2350 in BOOTSEL mode and prints it (bus,
address, serial) in each confirmation gate. With several boards attached, pin
one with `PICOTOOL_DEVICE_SEL='--bus 1 --address 7'` (or `--ser <serial>`).
P4 and P5 need `jq` and the seal JSON of the firmware you provisioned with: they
compare the key on the board against it.

Order of operations is the safety mechanism:

- **P1** proves the *signed* image boots while the bootrom still ignores
  signatures — validating the seal pipeline before anything irreversible.
- **P2** burns only the key hash; the device still boots anything.
- **P4** is the lockdown. All of its burns are mandatory for a production unit.
- **P5** items are optional, independent and each gated.

### An interrupted P2

P2 writes `KEY_VALID` and the sixteen `BOOTKEY0` rows in one `picotool otp
load`. If that is cut short (cable, power), the flag can be set over blank or
partial key rows. Running P2 again burns nothing; it compares the rows with
the seal JSON and stops with the first row that differs. Such a board is not
bricked, because secure boot is still off, and P4 refuses it. Completing the
key means loading the missing `BOOTKEY0` rows by hand with `picotool otp load`
and a JSON that holds only `bootkey0`. That path has not been exercised on
hardware: try it on a sacrificial board first, and run P2 again afterwards to
confirm the key before going on.

### What P4 does, and why

Before the first write it reads back, and requires:

| Read back                  | Required                              | Otherwise                                                              |
| -------------------------- | ------------------------------------- | ---------------------------------------------------------------------- |
| `BOOT_FLAGS1.KEY_VALID`    | exactly `0x1` (slot 0 only)           | no key: secure boot would brick. Another slot: a key you did not burn. |
| `BOOT_FLAGS1.KEY_INVALID`  | bit 0 clear                           | the project key is revoked: secure boot would brick.                   |
| `BOOTKEY0_0`..`BOOTKEY0_15` | equal to `bootkey0` in the seal JSON | the board would trust a different key from yours.                      |

Then it burns, reading each fuse back before going on:

1. **`BOOT_FLAGS1.KEY_INVALID = 0xE`** (gate `BURN P4-KEYS`). The chip has four
   boot-key slots and only slot 0 is used. An open slot lets anyone who can
   reach the USB bootloader add their own key later and boot their own signed
   firmware. An invalid mark overrides a valid one and cannot be removed. It
   comes first so that there is no moment with secure boot on and slots open.
   It also means the boot key can never be rotated on this unit.
2. **`CRIT1.SECURE_BOOT_ENABLE`** (gate `BURN P4`). The point of no return: only
   images signed with `keys/PicoSignet-boot.pem` boot.
3. **`CRIT1.DEBUG_DISABLE`** (gate `BURN P4-DEBUG`). Secure boot does not close
   the debug port: a probe on SWD can read the device's secrets.

Immediately afterwards verify: the signed image boots, `picosignet status` shows
`secure boot: true`, and an **unsigned** UF2 is refused.

P4 and P5 end by printing every relevant fuse as read back from the device, and
a verdict. Their exit status is **0** only for a locked-down unit, **3** when the
stage finished but the unit is **not** locked down, and another non-zero value
when they stopped on an error.

To keep the debug port open on a bench unit, pass
`--leave-debug-open-not-for-production` to P4. Such a unit is **not** a
production unit: the summary says so, the exit status is 3, and it must not be
given a CA key that matters. Without the flag, not confirming the debug burn is
an error. Running P4 again without the flag burns it later.

### Units provisioned with the earlier script

Earlier versions enabled secure boot without invalidating the spare key slots,
and offered the debug disable as an optional P5 item. Run **P4** again on each
such unit (BOOTSEL mode, same seal JSON):

```sh
scripts/provision_production.sh P4
```

It checks the boot key first, skips the burns already done, and performs the
missing ones (`BURN P4-KEYS`, `BURN P4-DEBUG`). Two cases need a decision
instead:

- **P4 reports a `KEY_VALID` other than `0x1`, or a different key.** Someone may
  have enrolled a key on this unit, or you are using the wrong seal JSON. Rule
  out the second; otherwise take the unit out of service and do not trust its CA
  key.
- **PICOBOOT is already disabled.** `picotool` can no longer reach the unit, so
  the script cannot read or complete it. You cannot confirm over USB that its
  spare slots and debug port are closed.

### P5: optional hardening

- **Glitch detectors** (`CRIT1.GLITCH_DETECTOR_ENABLE`/`SENS`): the boot ROM arms
  them, instead of only the firmware.
- **Disable PICOBOOT** (`BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC`). This
  closes `picotool`'s USB interface: whoever holds the board can no longer read,
  erase or rewrite flash or burn OTP with it (see "Flash writer" in
  `THREAT_MODEL.md`). The price: `picotool`, `make flash-uf2-signed` and this
  script stop working on the unit, and firmware updates are only possible by
  copying a **signed** UF2 to the BOOTSEL drive. Never also disable the MSD
  interface, or the device cannot be updated at all. Whether drag-and-drop can
  still overwrite data sectors afterwards has not been tested. Because no fuse
  can be burned over USB afterwards, P5 offers this only once P4 is complete.

Dry-run the whole sequence P1→P5 (including the unsigned-refused negative
test) on a sacrificial board before touching a real production unit.

Firmware updates after lockdown: build, `make uf2-signed`, reboot to BOOTSEL,
copy the **signed** UF2. Anti-rollback versioning (`picotool seal --rollback`)
is available if downgrade attacks enter your threat model; it burns an OTP row
per version step.

## 2. Trust the CA on your SSH servers

```sh
sudo cp cerberus-ca.pub /etc/ssh/cerberus-ca.pub
# /etc/ssh/sshd_config:
#   TrustedUserCAKeys /etc/ssh/cerberus-ca.pub
sudo systemctl reload sshd
```

## 3. Run the bridge for ssh-cert-api

The bridge exposes the device's protocol over VSOCK/TCP/Unix and reproduces the
enclave's framing, limits, and 32-connection cap. It pushes wall-clock time to
the device on connect and every 5 minutes, and **firewalls management commands**
away from network clients by default.

```sh
# TCP (simplest for a non-Nitro host):
picosignet bridge --listen tcp:127.0.0.1:5000

# Unix socket:
picosignet bridge --listen unix:/run/PicoSignet.sock

# VSOCK (Nitro-style drop-in — see the CID-16 note below):
picosignet bridge --listen vsock:5000
```

`ssh-cert-api` dials VSOCK **CID 16, port 5000**. On a plain Linux host you cannot
bind a vsock listener as CID 16 (loopback is CID 1), so a true drop-in points the
API at the bridge instead. In order of preference:

- **Endpoint override (recommended).** ssh-cert-api reads `CERBERUS_SIGNER_ENDPOINT`
  (implemented on the cerberus `usbhsm-signer-endpoint` branch — `enclave/endpoint.go`):

  ```sh
  picosignet bridge --listen tcp:127.0.0.1:5000 &
  CERBERUS_SIGNER_ENDPOINT=tcp://127.0.0.1:5000 ssh-cert-api ...
  # or over a unix socket:
  picosignet bridge --listen unix:/run/PicoSignet.sock &
  CERBERUS_SIGNER_ENDPOINT=unix:///run/PicoSignet.sock ssh-cert-api ...
  ```

  Unset, ssh-cert-api behaves exactly as before (VSOCK CID 16) — the override is
  opt-in and transport-transparent (same framing/deadlines).

  Note: on a non-Nitro host, ssh-cert-api's startup `LoadKeySigner` also fetches
  AWS credentials from IMDS and starts a KMS VSOCK proxy. The PicoSignet device
  ignores the credentials, but those startup steps assume an EC2/Nitro
  environment; running fully off-Nitro may need them stubbed/skipped separately.

- Run the bridge inside a VM whose guest CID is set to 16 (no api change).
- `socat VSOCK-LISTEN:5000,fork TCP:127.0.0.1:5000` alongside `picosignet bridge
  --listen tcp:127.0.0.1:5000` (no api change).

Only enable `--allow-remote-mgmt` if you deliberately want provisioning over the
network; by default, `init`/`unlock`/`generateKey`/etc. are local-CLI only.
`--allow-remote-mgmt` applies to *every* listener the bridge process serves —
if you run a bridge with both a locally-trusted socket and a network-facing
one, enabling it to reach the local socket also opens management on the
network one. Prefer tagging just the listener that needs it instead, with a
`+mgmt` suffix on that entry in `--listen`:

```sh
# Management allowed only on the local unix socket; the network-facing vsock
# listener stays signer-only even though the process serves both.
picosignet bridge --listen unix:/run/picosignet/mgmt.sock+mgmt,vsock:5000
# then, from the same host:
picosignet unlock --bridge unix:/run/picosignet/mgmt.sock
```

`factory-reset` and `reboot-bootloader` on a production device require the PIN
the same way `unlock` does. Forgotten-PIN recovery requires holding GPIO15 low
while resetting the device, then using `--physical-recovery` only to suppress
the CLI's PIN prompt; the device independently enforces the boot-time latch.

## 4. Verify end-to-end

```sh
picosignet self-test
# runs the on-device KATs (incl. the OTP-secret presence check) AND signs a
# throwaway key, verifying the certificate against the device CA with
# x/crypto/ssh.
```

A full client flow then looks like cerberus's: `ssh-cert-api` authenticates and
authorizes the user, calls the bridge with a `signSshKey` request, and returns
the certificate; the user drops it next to their key and SSHes in. The issued
certificate is byte-identical to one the enclave would have produced (proven by
`make test-diff`), so `ssh-keygen -L` and `sshd` accept it unchanged.

## Operational notes

- **Time**: the device has no RTC. If you run management commands without the
  bridge, `picosignet set-time` first, or signing fails closed. The bridge handles
  this automatically.
- **Reboots**: dev devices reload the key automatically; prod devices come up
  `prodLocked` and need `unlock` again.
- **Security posture at a glance**: `picosignet status` reports `otp secret`,
  `glitch det` (detectors armed), `secure boot` (enforcement burned), and warns
  if the last reset was a glitch-detector trigger.
- **Backups**: there is intentionally no key export, and key blobs are bound to
  the chip's OTP secret — a flash image is not a backup. To survive device
  loss, trust **two** CA public keys on your servers (`TrustedUserCAKeys`
  accepts multiple lines), one per device, and keep a spare device provisioned
  and stored securely.

### Upgrading a device that ran earlier firmware

Earlier firmware protected its flash records (config, key, time floor) with a
CRC only. This firmware authenticates them with a key derived from the chip's
OTP secret, and rewrites the old records the first time it can vouch for them:

1. Flash the new firmware. `picosignet status` prints `legacy recs: true` and
   a warning, and a locked production device does not report its public key
   yet.
2. Production: `picosignet unlock` once. Dev: nothing to do, the boot migrates.
3. Check that `picosignet status` no longer shows `legacy recs: true`. The
   migration keeps the old config (retry limit, wipe on lockout) as it finds
   it and cannot tell whether it was altered before; `status` shows only
   `retries left`. For a device that was out of your hands while it ran the
   earlier firmware, a factory reset and a fresh `init` is the way to be sure.
4. When every device has been through this, build the firmware without the
   reader for the old records, so that they can never be put back:

   ```sh
   make uf2-signed FW_CARGO_FLAGS=--no-default-features
   ```

   A device that still holds old records reports `storageFault` on such a
   build and leaves them as they are; flash the default build again to
   migrate it. (The clock cannot be set over an old time floor either. Only
   where the device has no floor at all does `setTime` still store one.)
   Details: `FLASH_LAYOUT.md`, "Version 2 records".

Changing a PIN or rotating the key now leaves no copy of the previous key
record in flash. If either command reports that an older copy may remain, run
`picosignet self-test`: it passes once the device has repaired the copy, which
it retries at every boot.

### Rotating an Ed25519 CA key to P-384

Earlier firmware generated an Ed25519 CA key; current firmware generates only
ECDSA P-384 keys and refuses to sign with an Ed25519 one (see `THREAT_MODEL.md`,
"Key algorithm"). After flashing, such a device keeps its mode, PIN and key,
`picosignet status` shows `key type: ssh-ed25519` with a warning, and signing
fails with a message that names the fix. Rotate it:

```sh
picosignet unlock --bridge unix:/run/picosignet/mgmt.sock     # prod only
picosignet generate-key --force --bridge unix:/run/picosignet/mgmt.sock > ca-p384.pub
```

`generate-key --force` asks you to type `REPLACE` (skip with `--yes`) and, on a
production device, for the PIN again: the device does not let an unlocked
session alone replace the CA key.

Add the `ecdsa-sha2-nistp384` line to each server's `TrustedUserCAKeys` file next
to the old `ssh-ed25519` line, reload sshd, and confirm with
`picosignet self-test`. Remove the old line once the certificates it signed
have expired (24 h at most). The rotated key is wrapped under the current PIN;
nothing else about the device changes.

## Status LED

The on-board WS2812 mirrors the device state machine, so the current state is
visible at a glance:

| LED     | State                                                                                        |
| ------- | -------------------------------------------------------------------------------------------- |
| 🔵 blue  | Uninitialized — freshly flashed; run `init`                                                  |
| ⚪ white | Busy — held while a request is handled (a prod Argon2id `unlock` visibly holds white ≈1.4 s) |
| 🟢 green | DevReady / ProdReady — initialized and unlocked, ready to sign                               |
| 🟠 amber | ProdLocked — production device; run `unlock` with the PIN                                    |
| 🔴 red   | LockedOut — too many failed PIN attempts, or StorageFault — flash state unreadable at boot   |

**Off (no color)** means the application is not running — the board is in
BOOTSEL, or, after secure-boot lockdown (1c), the bootrom is refusing an
**unsigned** image. That is expected, not a brick: reflash the *signed* UF2
with `make flash-uf2-signed` (BOOTSEL via the BOOT button), or, once PICOBOOT
is disabled in P5, by copying the signed UF2 to the BOOTSEL drive.
