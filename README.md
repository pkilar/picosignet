# PicoSignet

[![CI](https://github.com/pkilar/picosignet/actions/workflows/ci.yml/badge.svg)](https://github.com/pkilar/picosignet/actions/workflows/ci.yml)
[![CodeQL](https://github.com/pkilar/picosignet/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/pkilar/picosignet/security/code-scanning)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
![Platform: RP2350](https://img.shields.io/badge/platform-RP2350-8a2be2)
![Rust](https://img.shields.io/badge/rust-stable-f74c00?logo=rust&logoColor=white)

![PicoSignet overview](docs/picosignet.svg)

An RP2350-based USB security key that acts as an SSH certificate-signing HSM,
**drop-in wire-compatible** with the cerberus `ssh-cert-signer` (an AWS Nitro
Enclave service). The ECDSA P-384 CA private key is generated **on the device**
and never leaves it — only the CA public key is exportable. The device answers the
exact same newline-delimited-JSON protocol cerberus `ssh-cert-api` already
speaks, so it is a hardware replacement for the enclave signer.

The build leans on the RP2350's security hardware: keys are generated from the
hardware TRNG, both wrapping keys are bound to a per-device secret locked in
on-die OTP (a flash chip-off dump alone cannot recover the CA key), voltage
glitch detectors are armed at boot, and production devices can burn signed-boot
enforcement so only project-signed firmware ever runs. It runs on the Waveshare
RP2350-One and the Tenstar RP2350-USB (see [Boards](#boards)).

Two operating modes:

- **dev** — fully operational the moment it is plugged in (the CA key is
  wrapped under an OTP-bound device key; possession equals signing, but the
  key resists at-rest capture).
- **production** — the CA key is wrapped under an Argon2id(PIN) + OTP-bound
  key. The device must be unlocked with the PIN before it will sign. Wrong-PIN
  attempts are rate-limited and the device locks out (optionally wiping the
  key) after a configurable budget.

## Why

cerberus anchors trust in AWS Nitro Enclaves + KMS attestation. `PicoSignet` moves
that anchor onto a physical key you hold: the same short-lived, principal-scoped
SSH user certificates, signed by a CA whose private half is sealed in hardware.

## Architecture

![PicoSignet architecture](docs/architecture.svg)

- **`hsm-core`** — `no_std`+`alloc` Rust library holding *all* the logic: the
  protocol state machine, request validation (byte-compatible with cerberus),
  the OpenSSH certificate encoder, key wrapping, flash storage, the PIN counter,
  and the DRBG. Hardware lives behind traits (`EntropySource`, `Monotonic`,
  `FlashStore`), so the security-critical code is fully unit-tested on a
  workstation.
- **`hsm-fw`** — thin Embassy firmware for the RP2350 that supplies the real
  peripherals (USB CDC-ACM, QSPI flash, hardware TRNG, OTP device secret,
  glitch detectors, timer) and runs `hsm-core`'s dispatcher.
- **`hsm-sim`** — a host binary that runs `hsm-core` against an in-memory HAL
  over stdin/stdout, used by the differential test suite.
- **`host/`** — the Go `PicoSignet` tool: a bridge daemon (serial ↔ vsock/tcp/unix)
  and a provisioning/management CLI. Reuses cerberus's `messages` module for the
  signer-path wire types.

## Repository layout

| Path                  | Purpose                                                                                                                                                            |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `hsm-core/`           | core library (protocol, crypto, storage, state machine)                                                                                                            |
| `hsm-sim/`            | stdin/stdout simulator                                                                                                                                             |
| `hsm-fw/`             | RP2350 Embassy firmware                                                                                                                                            |
| `host/`               | Go bridge + CLI (`PicoSignet`)                                                                                                                                     |
| `tests/differential/` | Go suite: HSM certs round-tripped through `x/crypto/ssh`                                                                                                           |
| `tests/golden/`       | deterministic golden-vector certs verified with `ssh-keygen -L`                                                                                                    |
| `tests/hil/`          | hardware-in-the-loop end-to-end script                                                                                                                             |
| `tests/usb-session/`  | the firmware's USB session logic (`hsm-fw/src/usb.rs`) run on the host over a scripted USB controller                                                              |
| `tests/provision/`    | the provisioning script run against a stand-in `picotool` that models the OTP rows                                                                                 |
| `docs/`               | [`PROTOCOL.md`](docs/PROTOCOL.md), [`FLASH_LAYOUT.md`](docs/FLASH_LAYOUT.md), [`THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`PROVISIONING.md`](docs/PROVISIONING.md) |

## Boards

The firmware runs on two RP2350A USB-stick boards. They differ in the pin of
the WS2812 status LED, so the board is chosen when the firmware is built:

| Board                | Build                               | Status LED       | Flash  |
| -------------------- | ----------------------------------- | ---------------- | ------ |
| Waveshare RP2350-One | `make uf2` (the default)            | WS2812 on GPIO16 | 4 MiB  |
| Tenstar RP2350-USB   | `make uf2 BOARD=tenstar-rp2350-usb` | WS2812 on GPIO22 | 16 MiB |

`BOARD` goes with every firmware target (`uf2`, `uf2-signed`, `flash-uf2`,
`flash-uf2-signed`, `flash`). The rest is the same on both boards: the flash
layout (only the first 4 MiB are used), the recovery strap on GPIO15, the USB
identity and the provisioning steps. An image built for the other board does
not show the device state on the LED.

## Build & test

```sh
make test         # hsm-core unit + golden tests on the host
make build-fw     # cross-build the RP2350 firmware (release)
make go-test      # Go bridge/CLI vet + tests
make go-build     # build the host picosignet CLI -> target/picosignet
make install      # install the picosignet CLI to $GOPATH/bin (on PATH)
make test-diff    # differential: every HSM cert == x/crypto/ssh re-marshal
make test-usb     # firmware USB session: relock on close, reopen, suspend, reset
make test-provision  # provisioning script against a stand-in picotool (burns nothing)
make uf2          # produce an (unsigned) UF2 for BOOTSEL flashing
make uf2-signed   # signed UF2 + boot-key OTP JSON (production secure boot)
make flash-uf2    # flash over picoboot (device in BOOTSEL)
make flash-uf2-signed  # flash the SIGNED image (required after secure boot / P4)
make flash        # flash an attached probe via probe-rs
make hil          # full dev+prod flow on a real device (see tests/hil)
```

Toolchain: stable Rust with the `thumbv8m.main-none-eabihf` target, Go 1.27+,
`picotool` (UF2 conversion, signing, OTP provisioning), and (for the golden/HIL
checks) `ssh-keygen`.

## Quick start (hardware)

```sh
# 0. Build & install the host CLI (puts `picosignet` on your PATH via $GOPATH/bin;
#    or run `make go-build` and invoke ./target/picosignet instead).
make install

# 1. Flash the firmware (BOOTSEL: hold BOOTSEL, plug in, copy the UF2).
make uf2 && cp target/thumbv8m.main-none-eabihf/release/hsm-fw.uf2 /run/media/$USER/RP2350/

# 2. Provision a dev key and export the CA public key.
#    init needs --dev (no PIN) or --prod; there is no default.
picosignet init --dev
picosignet generate-key
picosignet pubkey > cerberus-ca.pub

# 3. Trust the CA on your SSH servers.
#    /etc/ssh/sshd_config:  TrustedUserCAKeys /etc/ssh/cerberus-ca.pub

# 4. Run the bridge so ssh-cert-api can use the device.
picosignet bridge --listen tcp:127.0.0.1:5000

# 5. Confirm everything end-to-end.
picosignet self-test
```

A production-mode device relocks whenever the serial port is closed, so unlock
it through a running bridge (`picosignet bridge --listen
unix:/run/picosignet/mgmt.sock+mgmt,...`, then `picosignet unlock --bridge
unix:/run/picosignet/mgmt.sock`; all device commands accept `--bridge`).

Flags come before any other argument, and an argument a command does not take is
an error. `picosignet status` shows whether the device booted with the
physical-recovery strap set, and every device command and the bridge warn when
it did.

A bridge listener without management forwards a request only when it names
exactly one signer operation and every field in it is known, spelled exactly; a
misspelt option is refused rather than dropped. A client connection stays open
as long as it keeps sending, unless `--max-conn-lifetime` sets a limit.

For production mode (`picosignet init --prod`), the secure-boot lockdown runbook,
and deployment details, see [`docs/PROVISIONING.md`](docs/PROVISIONING.md). For
what the RP2350 security hardware does and does not buy (OTP-bound keys, glitch
detectors, signed boot — and the honest residual risks), see
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Compatibility

The signer-path protocol (`signSshKey`, `ping`, `loadKeySigner`,
`getEnclaveMetrics`) is byte-compatible with cerberus `messages`. The device
adds an `hsm` management envelope for provisioning; Go's `encoding/json` ignores
it on the signer side, so the variant is additive and safe. The differential
suite proves every issued certificate is byte-identical to one
`golang.org/x/crypto/ssh` would marshal. See [`docs/PROTOCOL.md`](docs/PROTOCOL.md)
for the full wire spec and the handful of documented divergences.

The CA key is ECDSA P-384 (`ecdsa-sha2-nistp384`), following NSA's December
2026 advisory that moves roots of trust off EdDSA; user keys may still be RSA,
ECDSA or Ed25519. A device provisioned by earlier firmware has an Ed25519 CA
key, which this firmware keeps but never signs with: `picosignet status` warns,
and [`docs/PROVISIONING.md`](docs/PROVISIONING.md#rotating-an-ed25519-ca-key-to-p-384)
gives the rotation steps.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
