#!/usr/bin/env bash
# Production OTP provisioning for a PicoSignet RP2350 device.
#
# !!! THIS SCRIPT BURNS ONE-TIME-PROGRAMMABLE FUSES. STAGES P2/P4/P5 ARE !!!
# !!! PERMANENT AND CANNOT BE UNDONE. A MISTAKE CAN BRICK THE BOARD.     !!!
#
# Implements the staged runbook from docs/PROVISIONING.md:
#   P1  flash the SIGNED image and verify it boots (reversible — the bootrom
#       ignores signatures until P4; this validates the seal/sign step)
#   P2  burn the boot-key hash: BOOTKEY0 + BOOT_FLAGS1.KEY_VALID  [IRREVERSIBLE]
#   P3  power-cycle check: signed image still boots               (reversible)
#   P4  mandatory lockdown, in this order, each read back         [IRREVERSIBLE]
#         a. BOOT_FLAGS1.KEY_INVALID = 0xE  (no key can be added later)
#         b. CRIT1.SECURE_BOOT_ENABLE       (point of no return: only images
#            signed with keys/PicoSignet-boot.pem will ever boot)
#         c. CRIT1.DEBUG_DISABLE            (secure boot does not close SWD)
#   P5  optional hardening, each gated separately                 [IRREVERSIBLE]
#
# Usage: scripts/provision_production.sh <P1|P2|P3|P4|P5>
#            [--leave-debug-open-not-for-production]     (P4 only)
# The flag skips P4c. Such a unit is NOT a locked-down production unit: the
# summary says so and the exit status is 3.
#
# Exit status of P4 and P5: 0 = the fuses read back as a locked-down unit,
# 3 = the stage finished but the unit is NOT locked down, anything else = it
# stopped on an error.
#
# The device must be in BOOTSEL mode for every stage (picosignet reboot-bootloader,
# or hold BOOTSEL while plugging in). Every irreversible gate requires typing
# the literal confirmation phrase.
#
# Device binding: exactly ONE RP2350 in BOOTSEL (USB 2e8a:000f) must be visible,
# else the script aborts. That device's --bus/--address is passed to EVERY
# picotool call and printed in each confirmation gate. With several boards
# attached, pin one explicitly: PICOTOOL_DEVICE_SEL='--bus 1 --address 7' (or
# '--ser <serial>'); only --bus/--address/--ser are accepted in it.
#
# Each stage reads current OTP state first (read-only) and acts on it:
#   * P2 burns nothing if the key is already burned (BOOTKEY0 is one-time —
#     never re-burn); it then checks that the key on the board is the one in
#     the seal JSON, and stops with an error if it is not.
#   * P4 REFUSES unless KEY_VALID is exactly slot 0, KEY_INVALID leaves slot 0
#     usable and BOOTKEY0 equals the hash in the seal JSON.
#   * P4/P5 skip fuses that are already set, so P4 also completes a unit that
#     was locked down by an earlier version of this script. Unreadable or
#     unparseable state aborts the stage (nothing is guessed).
#
# Prerequisites: make keygen && make uf2-signed; keys/PicoSignet-boot.pem backed up
# OFFLINE, TWICE — after P4, losing it permanently bricks firmware updates.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$here/.."
signed_uf2="$root/target/thumbv8m.main-none-eabihf/release/hsm-fw-signed.uf2"
bootkey_otp="$root/keys/picosignet-bootkey-otp.json"

stage="${1:-}"
[ "$#" -gt 0 ] && shift

die() { echo "ERROR: $*" >&2; exit 1; }

# The only option. It is long and spelled out, and an argument rather than a
# variable, so that it cannot be set by accident or left over in a shell.
leave_debug_open=0
for arg in "$@"; do
    case "$arg:$stage" in
    --leave-debug-open-not-for-production:P4) leave_debug_open=1 ;;
    *) die "unexpected argument '$arg' for stage '$stage'. No fuses were touched." ;;
    esac
done

# Every fuse write this run has attempted, for the report on abort.
BURNS=()

gate() { # gate <stage> <description...>
    local s="$1"; shift
    echo
    echo "=============================================================="
    echo " IRREVERSIBLE: $*"
    echo " Target device: ${DEV_DESC:-unknown}"
    echo " This burns OTP fuses on the connected device. There is no undo."
    echo "=============================================================="
    printf 'Type "BURN %s" to continue: ' "$s"
    read -r answer || answer=""
    if [ "$answer" != "BURN $s" ]; then
        if [ "${#BURNS[@]}" -eq 0 ]; then
            echo "aborted (no fuses touched)"
        else
            echo "aborted at 'BURN $s': that fuse was not burned"
        fi
        exit 1
    fi
}

need_artifacts() {
    [ -f "$signed_uf2" ] || { echo "missing $signed_uf2 — run 'make uf2-signed'"; exit 1; }
    [ -f "$bootkey_otp" ] || { echo "missing $bootkey_otp — run 'make uf2-signed'"; exit 1; }
}

# ---- target-device binding --------------------------------------------------
# Every picotool call that touches the board passes "${DEV_SEL[@]}", so the
# precondition read and the burn can never hit different boards.
# ASSUMPTION: picotool has no device-list command with a documented machine-
# readable output ('picotool info' prints a human-oriented report whose layout
# is not verified), so BOOTSEL boards are counted via sysfs (Linux only) by the
# RP2350 BOOTSEL VID:PID 2e8a:000f. On other hosts, or with several boards
# attached, pin one with PICOTOOL_DEVICE_SEL (see header).
DEV_SEL=()
DEV_DESC=""

resolve_device() {
    local pin="${PICOTOOL_DEVICE_SEL:-}" d bus addr ser i=0
    local -a toks=() found=()
    if [ -n "$pin" ]; then
        read -r -a toks <<<"$pin"
        # Only --bus/--address/--ser VALUE pairs; anything else (e.g. -f, which
        # resets a running device) is refused. Must name one device unambiguously.
        local have_ser=0 have_bus=0 have_addr=0
        while [ "$i" -lt "${#toks[@]}" ]; do
            if [ $((i + 1)) -ge "${#toks[@]}" ] || [[ "${toks[$((i + 1))]}" == -* ]]; then
                die "PICOTOOL_DEVICE_SEL: option '${toks[$i]}' needs a value (got: $pin)"
            fi
            case "${toks[$i]}" in
            --ser) have_ser=1 ;;
            --bus) have_bus=1 ;;
            --address) have_addr=1 ;;
            *) die "PICOTOOL_DEVICE_SEL: only --bus/--address/--ser allowed (got: $pin)" ;;
            esac
            i=$((i + 2))
        done
        if [ "$have_ser" -eq 0 ] && { [ "$have_bus" -eq 0 ] || [ "$have_addr" -eq 0 ]; }; then
            die "PICOTOOL_DEVICE_SEL must contain --ser, or both --bus and --address (got: $pin)"
        fi
        DEV_SEL=("${toks[@]}")
        DEV_DESC="operator-pinned picotool selection: ${DEV_SEL[*]}"
        return 0
    fi
    for d in /sys/bus/usb/devices/*; do
        [ -r "$d/idVendor" ] && [ -r "$d/idProduct" ] || continue
        [ "$(cat "$d/idVendor"):$(cat "$d/idProduct")" = "2e8a:000f" ] || continue
        found+=("$d")
    done
    if [ "${#found[@]}" -eq 0 ]; then
        echo "ERROR: no RP2350 in BOOTSEL mode (USB 2e8a:000f) found. Put the board in"
        echo "BOOTSEL mode (hold BOOTSEL while plugging in, or 'picosignet reboot-bootloader')"
        echo "and retry, or set PICOTOOL_DEVICE_SEL on a non-Linux host. No fuses were touched."
        exit 1
    fi
    if [ "${#found[@]}" -gt 1 ]; then
        echo "ERROR: ${#found[@]} RP2350 boards in BOOTSEL mode are visible; refusing to guess:"
        for d in "${found[@]}"; do
            echo "  bus $(cat "$d/busnum") address $(cat "$d/devnum") serial $(cat "$d/serial" 2>/dev/null || echo '<none>')"
        done
        echo "Unplug all but the target board, or pin one with PICOTOOL_DEVICE_SEL"
        echo "(e.g. PICOTOOL_DEVICE_SEL='--bus 1 --address 7'). No fuses were touched."
        exit 1
    fi
    d="${found[0]}"
    bus="$(cat "$d/busnum")"
    addr="$(cat "$d/devnum")"
    ser="$(cat "$d/serial" 2>/dev/null || true)"
    # Bus and address identify one device for as long as it stays plugged in;
    # a re-plug gets a new address, so a stale selection matches nothing and
    # the stage aborts. The serial is shown for the operator but not passed:
    # whether picotool's --ser matches the sysfs string is not verified.
    DEV_SEL=(--bus "$bus" --address "$addr")
    DEV_DESC="RP2350 BOOTSEL (2e8a:000f) bus $bus address $addr serial ${ser:-<none>}"
}

# ---- OTP state inspection (READ-ONLY: 'otp get' never writes a fuse) -------
# require_device: bind to exactly one target, then abort if it cannot be read,
# so a later parse failure is a parse failure, not merely a disconnected board.
require_device() {
    resolve_device
    echo "Target device: $DEV_DESC"
    if ! picotool otp get -n "${DEV_SEL[@]}" CRIT1.SECURE_BOOT_ENABLE >/dev/null 2>&1; then
        echo "ERROR: cannot read OTP from the target device above. Put the board in BOOTSEL"
        echo "mode (hold BOOTSEL while plugging in, or 'picosignet reboot-bootloader')"
        echo "and retry. No fuses were touched."
        exit 1
    fi
}

# The helpers below that return through a global must be called as plain
# statements: they end the script themselves on anything they cannot read.

# otp_get <selector> -> OTP_OUT, picotool's readout without descriptions.
otp_get() {
    OTP_OUT="$(picotool otp get -n "${DEV_SEL[@]}" "$1" 2>/dev/null)" ||
        die "'picotool otp get $1' failed on the target device; refusing to guess."
    OTP_OUT="${OTP_OUT//$'\r'/}"
}

# otp_field <REGISTER.FIELD> -> FIELD_VALUE (decimal).
# picotool prints "    field NAME (bits 0-3) = e": hex with NO 0x prefix
# ("= %x" in otp get, picotool 2.2.0 and 2.3.1). For registers kept in several
# rows it is the value of the rows' vote, which is what the bootrom acts on.
# Exactly one such line, for the field that was asked for, or nothing.
otp_field() {
    local sel="$1" line re count=0 width=0
    otp_get "$sel"
    re="^[[:space:]]*field ${sel#*.} \((bit [0-9]+|bits ([0-9]+)-([0-9]+))\) = ([0-9a-f]{1,6})[[:space:]]*$"
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || continue
        count=$((count + 1))
        width=1
        [ -z "${BASH_REMATCH[2]}" ] || width=$((BASH_REMATCH[3] - BASH_REMATCH[2] + 1))
        FIELD_VALUE=$((16#${BASH_REMATCH[4]}))
    done <<<"$OTP_OUT"
    if [ "$count" -ne 1 ] || [ $((FIELD_VALUE >> width)) -ne 0 ]; then
        die "cannot parse the value of $sel from picotool output; refusing to guess. Output was: $OTP_OUT"
    fi
}

# otp_state <selector> -> echoes 'set' (nonzero) | 'clear' (zero).
# Callers MUST use the plain-assignment form  x="$(otp_state SEL)"  so set -e
# aborts the script (inside echo/test/|| contexts the failure would be swallowed).
otp_state() {
    local FIELD_VALUE
    otp_field "$1"
    if [ "$FIELD_VALUE" -ne 0 ]; then echo set; else echo clear; fi
}

# expected_bootkey -> EXPECTED_ROWS: what BOOTKEY0_0..15 must read for the hash
# in the seal JSON (32 bytes, two per ECC row, low byte first).
expected_bootkey() {
    local rows
    command -v jq >/dev/null || die "need 'jq' to read the boot-key hash from the seal JSON"
    [ -f "$bootkey_otp" ] || die "missing $bootkey_otp — run 'make uf2-signed'"
    rows="$(jq -r -s '
        if length == 1 and (.[0].bootkey0 | type == "array" and length == 32
            and all(.[]; type == "number" and . == floor and . >= 0 and . <= 255)
            and any(.[]; . != 0))
        then .[0].bootkey0 as $k | range(16) | $k[2 * .] + 256 * $k[2 * . + 1]
        else error("no usable bootkey0") end' "$bootkey_otp")" ||
        die "$bootkey_otp does not hold a 32-byte boot-key hash in .bootkey0"
    mapfile -t EXPECTED_ROWS <<<"$rows"
    [ "${#EXPECTED_ROWS[@]}" -eq 16 ] || die "could not derive 16 key rows from $bootkey_otp"
}

# bootkey_diff -> KEY_DIFF: empty if BOOTKEY0 on the device is the expected
# hash, else the first row that differs. A row reads "    VALUE 0x1234"
# (picotool 2.3.1) or "    VALUE 0x2a1234" with the ECC bits on top (2.2.0).
# picotool does not correct ECC, so a row it warns about cannot be trusted.
bootkey_diff() {
    local i line value count
    local re='^[[:space:]]*VALUE 0x([0-9a-f]{2})?([0-9a-f]{4})[[:space:]]*$'
    KEY_DIFF=""
    for ((i = 0; i < 16; i++)); do
        otp_get "BOOTKEY0_$i"
        [[ "$OTP_OUT" != *WARNING* ]] ||
            die "picotool warns about BOOTKEY0_$i; refusing to trust it. Output was: $OTP_OUT"
        count=0
        while IFS= read -r line; do
            [[ "$line" =~ $re ]] || continue
            count=$((count + 1))
            value=$((16#${BASH_REMATCH[2]}))
        done <<<"$OTP_OUT"
        if [ "$count" -ne 1 ] || ! grep -Eq "^ROW 0x[0-9a-f]+: OTP_DATA_BOOTKEY0_$i( |$)" <<<"$OTP_OUT"; then
            die "cannot parse BOOTKEY0_$i from picotool output; refusing to guess. Output was: $OTP_OUT"
        fi
        if [ "$value" -ne "${EXPECTED_ROWS[$i]}" ]; then
            KEY_DIFF="$(printf 'BOOTKEY0_%d reads 0x%04x, the seal JSON says 0x%04x' \
                "$i" "$value" "${EXPECTED_ROWS[$i]}")"
            return 0
        fi
    done
}

# Everything that must hold before secure boot may rest on this board's keys.
check_boot_key() {
    otp_field BOOT_FLAGS1.KEY_VALID
    [ "$FIELD_VALUE" -ne 0 ] ||
        die "BOOT_FLAGS1.KEY_VALID = 0x0: no boot key is valid, so secure boot would BRICK the board. Run P2 first."
    [ "$FIELD_VALUE" -eq 1 ] ||
        die "$(printf 'BOOT_FLAGS1.KEY_VALID = 0x%x, but it must be exactly 0x1 (slot 0 only). A key this script did not burn is marked valid: do not trust this board.' "$FIELD_VALUE")"
    otp_field BOOT_FLAGS1.KEY_INVALID
    [ $((FIELD_VALUE & 1)) -eq 0 ] ||
        die "$(printf 'BOOT_FLAGS1.KEY_INVALID = 0x%x: slot 0, which holds the boot key, is invalidated, so secure boot would BRICK the board.' "$FIELD_VALUE")"
    bootkey_diff
    [ -z "$KEY_DIFF" ] ||
        die "the boot key on the device is not the one in $bootkey_otp: $KEY_DIFF."
}

require_spare_slots_closed() {
    otp_field BOOT_FLAGS1.KEY_INVALID
    [ "$FIELD_VALUE" -eq $((0xE)) ] ||
        die "$(printf 'BOOT_FLAGS1.KEY_INVALID reads 0x%x, not 0xe (slots 1-3 invalid, slot 0 usable).' "$FIELD_VALUE")"
}

# ---- fuse writes ------------------------------------------------------------
# burn <REGISTER.FIELD> <value>: one write, then read the fuse back. The attempt
# is recorded first, because a write that fails may still have set bits.
burn() {
    BURNS+=("$1")
    picotool otp set "$1" "$2" "${DEV_SEL[@]}" ||
        die "'picotool otp set $1 $2' failed. The fuse may be partly written."
    otp_field "$1"
    [ "$FIELD_VALUE" -eq $(($2)) ] ||
        die "$(printf '%s reads back 0x%x after writing %s: the burn did not stick.' "$1" "$FIELD_VALUE" "$2")"
}

on_exit() {
    local rc=$?
    case "$rc" in 0 | 3) return ;; esac
    if [ "${#BURNS[@]}" -eq 0 ]; then
        echo "Nothing was burned in this stage." >&2
    else
        echo "Burns attempted in this stage before it stopped: ${BURNS[*]}." >&2
        echo "The final state was NOT verified. Fix the cause and re-run the stage." >&2
    fi
}

# Read every relevant fuse back and say what kind of unit this is. Ends the
# script with status 3 if it is not a locked-down production unit.
summary() {
    local kv ki sbe dbg gd_en gd_sens pbt key
    local -a missing=()
    otp_field BOOT_FLAGS1.KEY_VALID
    kv="$FIELD_VALUE"
    otp_field BOOT_FLAGS1.KEY_INVALID
    ki="$FIELD_VALUE"
    bootkey_diff
    key="${KEY_DIFF:-matches the seal JSON}"
    otp_field CRIT1.SECURE_BOOT_ENABLE
    sbe="$FIELD_VALUE"
    otp_field CRIT1.DEBUG_DISABLE
    dbg="$FIELD_VALUE"
    otp_field CRIT1.GLITCH_DETECTOR_ENABLE
    gd_en="$FIELD_VALUE"
    otp_field CRIT1.GLITCH_DETECTOR_SENS
    gd_sens="$FIELD_VALUE"
    otp_field BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC
    pbt="$FIELD_VALUE"

    [ "$kv" -eq 1 ] || missing+=("KEY_VALID is not exactly slot 0")
    [ "$ki" -eq $((0xE)) ] || missing+=("spare boot-key slots are not invalidated (run P4)")
    [ -z "$KEY_DIFF" ] || missing+=("BOOTKEY0 is not the key in the seal JSON")
    [ "$sbe" -eq 1 ] || missing+=("secure boot is not enabled (run P4)")
    [ "$dbg" -eq 1 ] || missing+=("DEBUG IS OPEN: a probe can read the device's secrets (run P4)")

    echo
    echo "---- fuse state read back from $DEV_DESC ----"
    printf '  BOOT_FLAGS1.KEY_VALID         = 0x%x\n' "$kv"
    printf '  BOOT_FLAGS1.KEY_INVALID       = 0x%x\n' "$ki"
    printf '  BOOTKEY0                      : %s\n' "$key"
    printf '  CRIT1.SECURE_BOOT_ENABLE      = %d\n' "$sbe"
    printf '  CRIT1.DEBUG_DISABLE           = %d\n' "$dbg"
    printf '  CRIT1.GLITCH_DETECTOR_ENABLE  = %d\n' "$gd_en"
    printf '  CRIT1.GLITCH_DETECTOR_SENS    = %d\n' "$gd_sens"
    printf '  BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC = %d\n' "$pbt"
    if [ "$pbt" -eq 1 ]; then
        echo "PICOBOOT: disabled. picotool can no longer load, read or erase over USB;"
        echo "  update by copying a signed UF2 to the BOOTSEL drive."
    else
        echo "PICOBOOT: NOT disabled (optional, P5). Whoever holds the board can still"
        echo "  read, erase and rewrite flash with picotool."
    fi
    if [ "${#missing[@]}" -eq 0 ]; then
        echo "RESULT: locked-down production unit (one boot key, secure boot on, debug off)."
        return 0
    fi
    echo "!!! RESULT: NOT A LOCKED-DOWN PRODUCTION UNIT !!!"
    printf '!!!   - %s\n' "${missing[@]}"
    exit 3
}

case "$stage" in
P1)
    need_artifacts
    require_device
    kv="$(otp_state BOOT_FLAGS1.KEY_VALID)"
    sbe="$(otp_state CRIT1.SECURE_BOOT_ENABLE)"
    echo "Current OTP state before P1:"
    echo "  BOOT_FLAGS1.KEY_VALID    = $kv"
    echo "  CRIT1.SECURE_BOOT_ENABLE = $sbe"
    echo "P1: flashing the SIGNED image (secure boot not yet enforced)."
    picotool load -u -v -x "$signed_uf2" "${DEV_SEL[@]}"
    echo "P1 done. Now run the full HIL suite against this image"
    echo "(tests/hil/run.sh) before proceeding to P2."
    ;;
P2)
    need_artifacts
    command -v jq >/dev/null || { echo "P2 needs 'jq' to strip secure_boot_enable from the seal JSON"; exit 1; }
    require_device
    # Idempotency: KEY_VALID is set by P2's load. If it is already set, the key
    # was burned before — do NOT load again (BOOTKEY0 is a one-time ECC row;
    # re-loading a different value would corrupt it). Skip and let the operator
    # confirm the existing rows match the JSON.
    kv="$(otp_state BOOT_FLAGS1.KEY_VALID)"
    if [ "$kv" = set ]; then
        echo "BOOT_FLAGS1.KEY_VALID is already set — the boot key was burned previously."
        echo "Nothing is burned (the key is one-time; re-burning is unnecessary and unsafe)."
        # Read-only. "Already burned" is checked, not assumed: an 'otp load'
        # that was interrupted can leave KEY_VALID set over blank or partial
        # key rows. Secure boot is still off, so such a board is not bricked,
        # but it must not go on to P4 (see "An interrupted P2" in
        # docs/PROVISIONING.md).
        expected_bootkey
        check_boot_key
        echo "Verified: slot 0 is the only valid boot key and holds the hash in $bootkey_otp."
        echo "Continue to P3."
        exit 0
    fi
    # kv is 'clear' here (an unreadable/unparseable flag already aborted in
    # otp_state). Secure boot is still OFF at this stage and 'otp load' verifies
    # its own write.
    # picotool seal bundles crit1.secure_boot_enable=1 into the SAME JSON as the
    # key hash, and 'otp load' burns EVERY field in the file. Loading it verbatim
    # would enable secure boot here in P2 — collapsing the reversible P2/P3
    # checkpoint into the irreversible P4 and skipping P4's explicit gate.
    # So burn ONLY the key hash + KEY_VALID now; P4 enables secure boot later.
    # .json suffix is REQUIRED: picotool infers file type from the extension and
    # refuses an extensionless file (it errors during arg parsing, before any
    # burn — but that aborts P2). Keep the same type the original .json had.
    key_only="$(mktemp --suffix=.json)"
    trap 'rm -f "$key_only"' EXIT
    jq 'del(.crit1)' "$bootkey_otp" > "$key_only"
    echo "P2 will burn the boot-key hash from: $bootkey_otp"
    echo "Rows: BOOTKEY0 (0x080-0x08F) + BOOT_FLAGS1.KEY_VALID."
    echo "Secure boot stays DISABLED after P2 — it is enabled later, gated, in P4."
    echo "Fields actually being loaded: $(jq -c 'keys' "$key_only")"
    gate P2 "burn boot-key hash (BOOTKEY0 + KEY_VALID)"
    picotool otp load "$key_only" "${DEV_SEL[@]}"   # 'load' reads the rows back and verifies them
    echo "Verifying burned key hash:"
    picotool otp get "${DEV_SEL[@]}" BOOTKEY0_0 BOOTKEY0_1 BOOTKEY0_2 BOOTKEY0_3
    echo "P2 done. Secure boot is still OFF; continue to P3 (power-cycle check)."
    ;;
P3)
    require_device
    echo "P3 state check (nothing is burned in this stage):"
    kv="$(otp_state BOOT_FLAGS1.KEY_VALID)"
    sbe="$(otp_state CRIT1.SECURE_BOOT_ENABLE)"
    echo "  BOOT_FLAGS1.KEY_VALID    = $kv    (expect 'set'   — P2 done)"
    echo "  CRIT1.SECURE_BOOT_ENABLE = $sbe    (expect 'clear' — P4 not yet)"
    [ "$kv" = set ]   || echo "  ! KEY_VALID is not set — run P2 before P4."
    [ "$sbe" = clear ] || echo "  ! SECURE_BOOT_ENABLE is already set — you are past P4."
    echo "Now power-cycle the device (unplug/replug) and confirm the signed image"
    echo "boots and 'picosignet status' shows secure boot: false (not enforced yet)."
    ;;
P4)
    trap on_exit EXIT
    expected_bootkey
    require_device
    # FAIL-CLOSED PRECONDITION, also on a unit where secure boot is already on
    # (completing an earlier lockdown): no fuse is written unless slot 0 is the
    # one valid key and holds this project's hash.
    check_boot_key
    echo "Precondition OK: slot 0 is the only valid boot key and matches $bootkey_otp."

    echo
    echo "(a) Invalidate the unused boot-key slots 1-3, so that no other key can be"
    echo "    enrolled later. This must be in place before secure boot is relied on."
    otp_field BOOT_FLAGS1.KEY_INVALID
    if [ "$FIELD_VALUE" -eq $((0xE)) ]; then
        echo "    already set — skipping."
    else
        gate P4-KEYS "invalidate boot-key slots 1-3 (BOOT_FLAGS1.KEY_INVALID = 0xE)"
        check_boot_key # again: the gate may have waited a long time
        burn BOOT_FLAGS1.KEY_INVALID 0xE
    fi

    echo
    echo "(b) Enable secure boot."
    sbe="$(otp_state CRIT1.SECURE_BOOT_ENABLE)"
    if [ "$sbe" = set ]; then
        echo "    already set — skipping."
    else
        echo "This is the POINT OF NO RETURN. After this burn:"
        echo "  - only images signed with keys/PicoSignet-boot.pem will boot"
        echo "  - losing that key means the device can never be updated again"
        echo "Do NOT proceed unless P1-P3 passed and the key is backed up offline."
        gate P4 "enable secure boot (CRIT1.SECURE_BOOT_ENABLE)"
        check_boot_key
        require_spare_slots_closed
        burn CRIT1.SECURE_BOOT_ENABLE 1
    fi

    echo
    echo "(c) Disable debug access (SWD). Secure boot does not close it, and a probe"
    echo "    can read the device's secrets."
    dbg="$(otp_state CRIT1.DEBUG_DISABLE)"
    if [ "$dbg" = set ]; then
        echo "    already set — skipping."
    elif [ "$leave_debug_open" -eq 1 ]; then
        echo "    !!! LEFT OPEN because of --leave-debug-open-not-for-production !!!"
    else
        gate P4-DEBUG "disable all debug access (CRIT1.DEBUG_DISABLE)"
        burn CRIT1.DEBUG_DISABLE 1
    fi

    echo
    echo "P4 done. Verify NOW:"
    echo "  1. power-cycle: the signed image must boot"
    echo "  2. 'picosignet status' must show secure boot: true"
    echo "  3. NEGATIVE TEST: an unsigned UF2 must be refused by the bootrom"
    summary
    ;;
P5)
    trap on_exit EXIT
    expected_bootkey
    require_device
    echo "P5: optional hardening. Each item is gated separately."
    sbe="$(otp_state CRIT1.SECURE_BOOT_ENABLE)"
    [ "$sbe" = set ] || \
        echo "NOTE: secure boot is not enabled yet (P4). P5 hardening normally follows P4."
    echo
    echo "(a) Force-arm glitch detectors from boot ROM (firmware arming becomes"
    echo "    redundant; sensitivity 2 matches the firmware default)."
    # The two rows are burned non-atomically, so each is checked and burned on
    # its own: a rerun after an interrupted burn completes the missing row.
    gd_en="$(otp_state CRIT1.GLITCH_DETECTOR_ENABLE)"
    gd_sens="$(otp_state CRIT1.GLITCH_DETECTOR_SENS)"
    if [ "$gd_en" = set ] && [ "$gd_sens" = set ]; then
        echo "    already set — skipping."
    else
        echo "    CRIT1.GLITCH_DETECTOR_ENABLE = $gd_en, CRIT1.GLITCH_DETECTOR_SENS = $gd_sens"
        if [ "$gd_en" = set ] || [ "$gd_sens" = set ]; then
            echo "    (one row is already set — a previous run was interrupted; completing the other)"
        fi
        printf 'Burn glitch-detector force-arm? [y/N] '
        read -r yn
        if [ "$yn" = "y" ]; then
            gate P5-GLITCH "force-arm glitch detectors (CRIT1.GLITCH_DETECTOR_ENABLE/SENS)"
            if [ "$gd_en" != set ]; then
                burn CRIT1.GLITCH_DETECTOR_ENABLE 1
            fi
            if [ "$gd_sens" != set ]; then
                burn CRIT1.GLITCH_DETECTOR_SENS 2
            fi
        fi
    fi
    echo
    echo "(b) Disable the PICOBOOT interface. picotool can then no longer load, read,"
    echo "    erase or burn anything over USB: firmware updates are only possible by"
    echo "    copying a signed UF2 to the BOOTSEL drive. NEVER also disable the MSD"
    echo "    interface or the device becomes un-updatable."
    pbt="$(otp_state BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC)"
    if [ "$pbt" = set ]; then
        echo "    already set — skipping."
    else
        # No later run can write OTP after this burn, so P4 has to be complete.
        otp_field BOOT_FLAGS1.KEY_VALID
        kv="$FIELD_VALUE"
        otp_field BOOT_FLAGS1.KEY_INVALID
        ki="$FIELD_VALUE"
        bootkey_diff
        dbg="$(otp_state CRIT1.DEBUG_DISABLE)"
        if [ "$kv" -ne 1 ] || [ "$ki" -ne $((0xE)) ] || [ -n "$KEY_DIFF" ] || [ "$sbe" != set ] ||
            [ "$dbg" != set ]; then
            echo "    NOT offered: P4 is not complete on this unit, and after this burn it"
            echo "    could never be completed. Run P4 first."
        else
            printf 'Burn DISABLE_BOOTSEL_USB_PICOBOOT_IFC? [y/N] '
            read -r yn
            if [ "$yn" = "y" ]; then
                gate P5-PICOBOOT "disable PICOBOOT (BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC)"
                burn BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC 1
            fi
        fi
    fi
    echo "P5 done."
    summary
    ;;
*)
    sed -n '2,/^set -euo pipefail$/{/^#/s/^# \{0,1\}//p}' "$0"
    exit 1
    ;;
esac
