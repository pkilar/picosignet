#!/usr/bin/env bash
# Golden-vector check: drive the simulator with a fixed RNG seed and fixed time,
# then confirm OpenSSH's own ssh-keygen -L parses the issued certificate and its
# fields match. This complements tests/differential (which checks byte-exact
# x/crypto/ssh compatibility) with an independent OpenSSH cross-check.
#
# Skips cleanly if ssh-keygen is unavailable.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."

if ! command -v ssh-keygen >/dev/null 2>&1; then
  echo "golden: ssh-keygen not found, skipping"
  exit 0
fi

echo "golden: building hsm-sim"
(cd "$root" && cargo build -q -p hsm-sim)
sim="$root/target/debug/hsm-sim"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# A fixed Ed25519 user public key (any valid key works; embedded for determinism).
ssh-keygen -t ed25519 -N '' -C 'golden@user' -f "$tmp/uk" -q
userkey="$(cat "$tmp/uk.pub")"

fixed_time=1700000000   # 2023-11-14T22:13:20Z
validity_hours=8

# Drive a deterministic dev flow.
{
  echo '{"hsm":{"init":{"mode":"dev"}}}'
  echo '{"hsm":{"generateKey":{}}}'
  printf '{"signSshKey":{"ssh_key":"%s","key_id":"golden-key-id","principals":["alice","ops"],"validity":"%dh","permissions":{"permit-pty":""},"critical_options":{"force-command":"/usr/bin/true"}}}\n' \
    "$userkey" "$validity_hours"
} | "$sim" --deterministic-rng deadbeef --fixed-time "$fixed_time" > "$tmp/out.jsonl"

# Extract the certificate (last line → signSshKey.signed_key).
cert="$(python3 -c '
import json,sys
last=open(sys.argv[1]).read().splitlines()[-1]
print(json.loads(last)["signSshKey"]["signed_key"])
' "$tmp/out.jsonl")"
echo "$cert" > "$tmp/cert.pub"

echo "golden: ssh-keygen -L output:"
# UTC, so the validity window below can be compared as text.
info="$(TZ=UTC ssh-keygen -L -f "$tmp/cert.pub")"
while IFS= read -r line; do echo "    $line"; done <<<"$info"

fail=0
# grep reads a here-string: in a pipe, grep -q leaving early can fail the
# pipeline under pipefail and report a line that is there as missing.
check() { if grep -q "$1" <<<"$info"; then echo "  ok: $2"; else echo "  FAIL: $2 (missing: $1)"; fail=1; fi; }

check 'user certificate' 'type is user certificate'
# ssh-keygen verifies the CA signature while parsing the certificate, so
# reaching this line means OpenSSH accepted it; also pin the CA's key type.
check 'using ecdsa-sha2-nistp384' 'CA key is ECDSA P-384'
check 'Key ID: "golden-key-id"' 'key id'
check 'force-command /usr/bin/true' 'critical option force-command'
check 'permit-pty' 'extension permit-pty'
# Validity window: from = fixed_time-300, to = fixed_time + 8h (GNU date).
from_utc="$(date -u -d "@$((fixed_time-300))" '+%Y-%m-%dT%H:%M:%S' 2>/dev/null || true)"
to_utc="$(date -u -d "@$((fixed_time+validity_hours*3600))" '+%Y-%m-%dT%H:%M:%S' 2>/dev/null || true)"
if [ -n "$from_utc" ]; then
  check "Valid: from $from_utc to $to_utc\$" 'validity window'
fi
# The whole principal list, so that a missing, extra or altered name all fail.
principals="$(echo "$info" | sed -n '/^ *Principals:/,/^ *Critical Options:/{//!p;}' | sed 's/^ *//')"
if [ "$principals" = $'alice\nops' ]; then
  echo "  ok: principals are exactly alice, ops"
else
  echo "  FAIL: principals are [${principals//$'\n'/, }], want [alice, ops]"
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "golden: FAILED"
  exit 1
fi
echo "golden: PASSED"
