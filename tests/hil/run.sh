#!/usr/bin/env bash
# Hardware-in-the-loop end-to-end test for a flashed PicoSignet device.
#
# Exercises the full dev and production lifecycles against real hardware using
# the PicoSignet CLI, and verifies issued certificates with ssh-keygen -L. This is
# DESTRUCTIVE: it factory-resets the device.
#
# Usage:  tests/hil/run.sh [/dev/serial/by-id/...]
#         (port auto-discovered if omitted)
#
# Requires: a flashed device, ssh-keygen. PINs are piped to the CLI (which reads
# non-interactive stdin), so this runs unattended.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
port="${1:-}"
portflag=()
[ -n "$port" ] && portflag=(--port "$port")

echo "hil: building PicoSignet CLI"
(cd "$root/host" && go build -o "$root/target/picosignet" ./cmd/picosignet)
cli="$root/target/picosignet"

# Flags follow the subcommand. target says how the next commands reach the
# device: the serial port, or the bridge while one is running.
target=("${portflag[@]}")
run() { local cmd="$1"; shift; echo "+ picosignet $cmd $*"; "$cli" "$cmd" "${target[@]}" "$@"; }

# A production device relocks when the port is closed, which every serial
# command does on exit. Whatever needs it unlocked goes through a bridge.
tmp="$(mktemp -d)"
bridge_pid=""
start_bridge() {
  "$cli" bridge "${portflag[@]}" --listen "unix:$tmp/mgmt.sock+mgmt" &
  bridge_pid=$!
  for _ in $(seq 100); do [ -S "$tmp/mgmt.sock" ] && break; sleep 0.1; done
  [ -S "$tmp/mgmt.sock" ] || { echo "hil: the bridge did not start" >&2; exit 1; }
  target=(--bridge "unix:$tmp/mgmt.sock")
}
stop_bridge() {
  if [ -n "$bridge_pid" ]; then
    kill "$bridge_pid" 2>/dev/null || true
    wait "$bridge_pid" || true
    bridge_pid=""
  fi
  target=("${portflag[@]}")
}
trap 'stop_bridge; rm -rf "$tmp"' EXIT

# Confirm a device is present before doing anything destructive.
if ! "$cli" status "${portflag[@]}" >/dev/null 2>&1; then
  echo "hil: no PicoSignet device found (flash the firmware and plug it in)" >&2
  exit 1
fi

PIN="correct-horse-battery-staple"
WRONGPIN="nope-nope-nope"

# factory-reset --yes reads nothing but the PIN, and only from a prod device.
echo "=== clean slate ==="
echo "$PIN" | run factory-reset --yes || true

echo "=== DEV FLOW ==="
run init --dev
run generate-key
run set-time
run status
run self-test            # signs a throwaway key and verifies against the device CA
run pubkey

echo "=== PROD FLOW ==="
run factory-reset --yes
printf '%s\n%s\n' "$PIN" "$PIN" | run init --prod --max-retries 3
run pubkey               # works while locked (public key stored in clear)
echo "  (expect failure: signing while locked)"
if run self-test 2>/dev/null; then echo "  UNEXPECTED: self-test passed while locked"; exit 1; fi
echo "  ok: locked device refuses to sign"

echo "  wrong PIN (expect ERR_BAD_PIN):"
if echo "$WRONGPIN" | run unlock 2>/dev/null; then echo "  UNEXPECTED: wrong PIN unlocked"; exit 1; fi
echo "  ok: wrong PIN rejected"

sleep 1 # the device refuses any attempt during its backoff

echo "  correct PIN:"
start_bridge
echo "$PIN" | run unlock
run set-time
run self-test
run lock
stop_bridge

echo "=== LOCKOUT ==="
echo "$PIN" | run factory-reset --yes
printf '%s\n%s\n' "$PIN" "$PIN" | run init --prod --max-retries 3
for i in 1 2 3; do
  echo "  bad attempt $i:"
  echo "$WRONGPIN" | run unlock 2>/dev/null || true
  sleep 2 # past the backoff, so that the next attempt counts
done
echo "  device should now be locked out; correct PIN must fail:"
if echo "$PIN" | run unlock 2>/dev/null; then echo "  UNEXPECTED: unlocked after lockout"; exit 1; fi
echo "  ok: locked out"

echo "  the PIN no longer authorizes factory-reset either:"
if echo "$PIN" | run factory-reset --yes 2>/dev/null; then echo "  UNEXPECTED: locked-out device erased by PIN"; exit 1; fi
echo "  ok: refused"

# Only the physical-recovery strap gets a locked-out device back, which takes
# someone at the board.
if [ -t 0 ]; then
  read -r -p "Hold GPIO15 low, reset the board, then press Enter: "
  run factory-reset --yes --physical-recovery
  run status
  echo "hil: PASSED (now remove the GPIO15 jumper and power-cycle the board)"
else
  echo "hil: PASSED, recovery reset SKIPPED (no terminal). The device is left locked out:"
  echo "     hold GPIO15 low, reset it, then run 'picosignet factory-reset --physical-recovery'."
fi
