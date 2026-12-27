#!/usr/bin/env bash
# Build the USB session tests and run every scenario in src/main.rs, each in
# its own process. Exit status 1 if any scenario fails.
#
#   tests/usb-session/run.sh            # all scenarios
#   tests/usb-session/run.sh reopen     # those whose name contains "reopen"
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release --locked --quiet
bin=target/release/usb-session

# Every arm of the scenario match is a test, so none can be left out here.
mapfile -t scenarios < <(grep -E '^        "[a-z0-9_]+"( \| "[a-z0-9_]+")* => \{$' src/main.rs | grep -oE '[a-z0-9_]{2,}')
if [ "${#scenarios[@]}" -lt 30 ]; then
    echo "found only ${#scenarios[@]} scenarios in src/main.rs: the list pattern no longer matches" >&2
    exit 1
fi

pass=0
fail=0
for s in "${scenarios[@]}"; do
    if [ $# -gt 0 ] && [[ "$s" != *"$1"* ]]; then
        continue
    fi
    if out=$(timeout 120 "$bin" "$s" 2>&1); then
        echo "ok   $s"
        pass=$((pass + 1))
    else
        echo "FAIL $s"
        printf '%s\n' "$out" | sed 's/^/     /' | head -20
        fail=$((fail + 1))
    fi
done
echo "usb-session: $pass passed, $fail failed"
if [ "$pass" -eq 0 ]; then
    echo "no scenario matched" >&2
    exit 1
fi
[ "$fail" -eq 0 ]
