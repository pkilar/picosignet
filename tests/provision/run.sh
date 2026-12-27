#!/usr/bin/env bash
# Tests for scripts/provision_production.sh against a stub picotool.
#
# The script under test burns fuses that cannot be restored, so it is never run
# with anything but the stub: it gets an environment emptied with 'env -i' and a
# PATH holding only the stub and a few basic tools, and the harness aborts
# unless 'picotool' resolves to the stub there. Each case works on a copy of the
# script in a temp dir, reading a made-up seal JSON; nothing under keys/ is
# read or created.
#
# Usage: bash tests/provision/run.sh [name-substring]
# PROVISION_SCRIPT=<file> tests another version of the script (e.g. an old one,
# to see the cases fail).
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="${PROVISION_SCRIPT:-$here/../../scripts/provision_production.sh}"
work="$(mktemp -d)" || exit 1
trap 'rm -rf "$work"' EXIT

abort() { echo "HARNESS ERROR: $*" >&2; exit 2; }

tools="$work/tools"
mkdir "$tools" || abort "mkdir"
for t in awk bash cat dirname env grep jq mktemp rm sed tail tr wc; do
    p="$(command -v "$t")" || abort "missing tool: $t"
    ln -s "$p" "$tools/$t" || abort "ln $t"
done

# shellcheck disable=SC2016 # literal text of the script, not to be expanded
key_line='bootkey_otp="$root/keys/picosignet-bootkey-otp.json"'
[ "$(grep -cxF "$key_line" "$script")" = 1 ] || abort "cannot redirect the seal JSON path in $script"

SEL=(--bus 1 --address 7)
PHRASES_P4=$'BURN P4-KEYS\nBURN P4\nBURN P4-DEBUG\n'
PHRASES_RETRO=$'BURN P4-KEYS\nBURN P4-DEBUG\n'
FLAG=--leave-debug-open-not-for-production
# The three mandatory burns, in order.
KI='BOOT_FLAGS1.KEY_INVALID 0xE'
SBE='CRIT1.SECURE_BOOT_ENABLE 1'
DBG='CRIT1.DEBUG_DISABLE 1'
PBT='BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC 1'

# ---- one device -------------------------------------------------------------
# seal_bytes [offset]: a made-up 32-byte hash as a JSON array.
seal_bytes() { jq -cn --argjson o "${1:-0}" '[range(32) | (. * 7 + 3 + $o) % 256]'; }

# new_unit [CRIT1] [BOOT_FLAGS1] [BOOT_FLAGS0]: a fresh board whose BOOTKEY0
# holds the hash of its seal JSON (the state P2 leaves is 'new_unit 0 1').
new_unit() {
    U="$(mktemp -d "$work/unit.XXXXXX")" || abort "mktemp"
    mkdir -p "$U/bin" "$U/scripts" "$U/seal" "$U/target/thumbv8m.main-none-eabihf/release" || abort "mkdir"
    cp "$here/stub-picotool.sh" "$U/bin/picotool" || abort "stub"
    chmod +x "$U/bin/picotool" || abort "stub"
    # shellcheck disable=SC2016 # literal text of the script, not to be expanded
    sed 's|^bootkey_otp="$root/keys/picosignet-bootkey-otp.json"$|bootkey_otp="$root/seal/bootkey-otp.json"|' \
        "$script" >"$U/scripts/provision.sh" || abort "copy"
    # shellcheck disable=SC2016
    grep -qxF 'bootkey_otp="$root/seal/bootkey-otp.json"' "$U/scripts/provision.sh" || abort "seal path not redirected"
    : >"$U/target/thumbv8m.main-none-eabihf/release/hsm-fw-signed.uf2"
    jq -cn --argjson k "$(seal_bytes)" \
        '{boot_flags1: {key_valid: 1}, bootkey0: $k, crit1: {secure_boot_enable: 1}}' \
        >"$U/seal/bootkey-otp.json" || abort "seal"
    {
        echo "CRIT1=${1:-0}"
        echo "BOOT_FLAGS1=${2:-0}"
        echo "BOOT_FLAGS0=${3:-0}"
        jq -rn --argjson k "$(seal_bytes)" 'range(16) | "BOOTKEY0_\(.)=\($k[2 * .] + 256 * $k[2 * . + 1])"'
    } >"$U/state" || abort "state"
    : >"$U/log"
}

fuse() { sed -n "s/^$1=//p" "$U/state"; }
set_fuse() { sed -i "s/^$1=.*/$1=$2/" "$U/state"; }

# run <input> <args...>: run the script on the current unit; extra environment
# (fault injection) comes from the FAULT array. Sets RC and OUT.
FAULT=()
run() {
    local input="$1"
    shift
    local -a e=(env -i PATH="$U/bin:$tools" HOME="$U" TMPDIR="$U" STUB_STATE="$U/state" STUB_LOG="$U/log"
        PICOTOOL_DEVICE_SEL="${SEL[*]}" "${FAULT[@]}")
    local found
    found="$("${e[@]}" bash -c 'command -v picotool')"
    if [ "$found" != "$U/bin/picotool" ] || ! grep -q '^# STUB-PICOTOOL-MARKER$' "$found"; then
        abort "picotool resolves to '$found', not the stub; refusing to run the script"
    fi
    : >"$U/log"
    OUT="$(printf '%s' "$input" | "${e[@]}" bash "$U/scripts/provision.sh" "$@" 2>&1)"
    RC=$?
}

# ---- assertions on the recorded invocations ----------------------------------
failures=0
bad() {
    failures=$((failures + 1))
    echo "    FAIL: $*"
    [ -z "${VERBOSE:-}" ] || printf '%s\n' "$OUT" | sed 's/^/      | /'
}
# burns: "SEL VALUE" of every 'otp set' and 'otp load', in order.
burns() { sed -n -e 's/^otp set \([^ ]* [^ ]*\) .*/\1/p' -e 's/^otp load .*/LOAD/p' "$U/log"; }
expect_burns() {
    local want got
    want="$(printf '%s\n' "$@")"
    got="$(burns)"
    [ "$got" = "$want" ] || bad "burns were [${got//$'\n'/, }], expected [${want//$'\n'/, }]"
}
expect_rc() { [ "$RC" = "$1" ] || bad "exit status $RC, expected $1"; }
# An error stop: neither success nor the "finished but not locked down" status.
expect_stopped() { [ "$RC" != 0 ] && [ "$RC" != 3 ] || bad "exit status $RC, expected an error"; }
expect_out() { grep -qF -- "$1" <<<"$OUT" || bad "output lacks '$1'"; }
expect_no_out() { ! grep -qF -- "$1" <<<"$OUT" || bad "output contains '$1'"; }
expect_nothing_burned() {
    expect_stopped
    expect_burns
    expect_out "Nothing was burned in this stage."
}
line_of() { grep -nF -- "$1" "$U/log" | head -n "${2:-1}" | tail -n 1 | cut -d: -f1; }
# Every burn is immediately followed by a read of the same fuse.
expect_read_back() {
    local n line sel next
    while IFS=: read -r n line; do
        sel="${line#otp set }"
        sel="${sel%% *}"
        next="$(sed -n "$((n + 1))p" "$U/log")"
        [ "$next" = "otp get -n ${SEL[*]} $sel" ] || bad "burn of $sel is followed by '$next', not its read-back"
    done < <(grep -n '^otp set ' "$U/log")
}
expect_bound() {
    local unbound
    unbound="$(grep -v -- "${SEL[*]}" "$U/log")" && bad "picotool calls without the device selection: $unbound"
}

# ---- P4: the mandatory lockdown ---------------------------------------------
test_happy_path_order_and_read_back() {
    new_unit 0 1
    run "$PHRASES_P4" P4
    expect_rc 0
    expect_burns "$KI" "$SBE" "$DBG"
    expect_read_back
    expect_bound
    [ "$(fuse BOOT_FLAGS1)" = $((0xE01)) ] || bad "BOOT_FLAGS1 = $(fuse BOOT_FLAGS1)"
    [ "$(fuse CRIT1)" = 5 ] || bad "CRIT1 = $(fuse CRIT1)"
    expect_out "RESULT: locked-down production unit"
    expect_out "PICOBOOT: NOT disabled"
    expect_no_out "NOT A LOCKED-DOWN"
}

test_preconditions_are_read_before_the_first_burn_and_again_before_secure_boot() {
    new_unit 0 1
    run "$PHRASES_P4" P4
    local ki sbe i sel
    ki="$(line_of 'otp set BOOT_FLAGS1.KEY_INVALID')"
    sbe="$(line_of 'otp set CRIT1.SECURE_BOOT_ENABLE')"
    [ -n "$ki" ] && [ -n "$sbe" ] || { bad "burns missing"; return; }
    for sel in BOOT_FLAGS1.KEY_VALID BOOT_FLAGS1.KEY_INVALID BOOTKEY0_{0..15}; do
        grep -qxF "otp get -n ${SEL[*]} $sel" <<<"$(sed -n "1,$((ki - 1))p" "$U/log")" ||
            bad "$sel not read before the first burn"
        # +2: skip the read-back that belongs to the burn itself.
        grep -qxF "otp get -n ${SEL[*]} $sel" <<<"$(sed -n "$((ki + 2)),$((sbe - 1))p" "$U/log")" ||
            bad "$sel not read again before secure boot"
    done
}

test_key_valid_other_than_slot0_burns_nothing() {
    local kv sbe
    for sbe in 0 1; do
        for kv in 0x0 0x2 0x3 0x4 0x5 0x8 0x9 0xf; do
            new_unit "$sbe" $((kv))
            run "$PHRASES_P4" P4
            expect_nothing_burned
            expect_out "BOOT_FLAGS1.KEY_VALID = $kv"
        done
    done
}

test_key_invalid_bit0_burns_nothing() {
    local ki sbe
    for sbe in 0 1; do
        for ki in 0x1 0x3 0xf; do
            new_unit "$sbe" $((1 | ki << 8))
            run "$PHRASES_P4" P4
            expect_nothing_burned
            expect_out "BOOT_FLAGS1.KEY_INVALID = $ki"
        done
    done
}

test_bootkey_mismatch_burns_nothing() {
    local row sbe
    for sbe in 0 1; do
        for row in 0 1 7 14 15; do
            new_unit "$sbe" 1
            set_fuse "BOOTKEY0_$row" $(($(fuse "BOOTKEY0_$row") ^ 1))
            run "$PHRASES_P4" P4
            expect_nothing_burned
            expect_out "BOOTKEY0_$row reads 0x"
        done
    done
    # Blank rows (KEY_VALID burned but the key never written).
    new_unit 0 1
    for row in {0..15}; do set_fuse "BOOTKEY0_$row" 0; done
    run "$PHRASES_P4" P4
    expect_nothing_burned
    # Right bytes, wrong order within a row.
    new_unit 0 1
    local v
    v="$(fuse BOOTKEY0_0)"
    set_fuse BOOTKEY0_0 $(((v & 0xff) << 8 | v >> 8))
    run "$PHRASES_P4" P4
    expect_nothing_burned
    # A different project key in the seal JSON.
    new_unit 0 1
    jq -c --argjson k "$(seal_bytes 1)" '.bootkey0 = $k' "$U/seal/bootkey-otp.json" >"$U/seal/new" &&
        mv "$U/seal/new" "$U/seal/bootkey-otp.json"
    run "$PHRASES_P4" P4
    expect_nothing_burned
}

test_unusable_seal_json_touches_no_device() {
    local good content
    good="$(seal_bytes)"
    for content in \
        '' 'not json' '{}' '{"bootkey0": null}' '{"bootkey0": "abc"}' '{"bootkey0": []}' \
        "{\"bootkey0\": $(jq -c '.[:31]' <<<"$good")}" \
        "{\"bootkey0\": $(jq -c '. + [1]' <<<"$good")}" \
        "{\"bootkey0\": $(jq -c '.[0] = 256' <<<"$good")}" \
        "{\"bootkey0\": $(jq -c '.[0] = -1' <<<"$good")}" \
        "{\"bootkey0\": $(jq -c '.[0] = 3.5' <<<"$good")}" \
        "{\"bootkey0\": $(jq -c '.[0] = "3"' <<<"$good")}" \
        "{\"bootkey0\": $(jq -cn '[range(32) | 0]')}" \
        "{\"bootkey0\": $good}{\"bootkey0\": $good}"; do
        new_unit 0 1
        printf '%s' "$content" >"$U/seal/bootkey-otp.json"
        run "$PHRASES_P4" P4
        expect_nothing_burned
        [ ! -s "$U/log" ] || bad "picotool was called with seal JSON '$content'"
    done
    new_unit 0 1
    rm "$U/seal/bootkey-otp.json"
    run "$PHRASES_P4" P4
    expect_nothing_burned
}

# Fail every single picotool call of a complete run, one at a time, in every
# way: the run must stop with an error and burn nothing after that call.
test_failed_or_garbled_call_at_every_point_stops_all_later_burns() {
    local start input total n kind line later
    for start in "0 1" "1 1"; do
        input="$PHRASES_P4"
        [ "$start" = "0 1" ] || input="$PHRASES_RETRO"
        # shellcheck disable=SC2086 # two words on purpose
        new_unit $start
        run "$input" P4
        expect_rc 0
        cp "$U/log" "$work/reference.log"
        total=$(($(wc -l <"$work/reference.log")))
        [ "$total" -gt 40 ] || bad "only $total calls in a complete run"
        for ((n = 1; n <= total; n++)); do
            line="$(sed -n "${n}p" "$work/reference.log")"
            for kind in fail status junk empty truncated; do
                # A burn's output is not parsed; only its failure matters.
                [[ "$kind" == fail || "$line" == "otp get"* ]] || continue
                # shellcheck disable=SC2086
                new_unit $start
                case "$kind" in
                fail) FAULT=(STUB_FAIL_AT="$n") ;;
                status) FAULT=(STUB_STATUS_AT="$n") ;;
                *) FAULT=(STUB_GARBAGE_AT="$n" STUB_GARBAGE_KIND="$kind") ;;
                esac
                run "$input" P4
                FAULT=()
                # The first call only proves OTP is readable; its text is unused.
                [ "$n" != 1 ] || [ "$kind" = fail ] || [ "$kind" = status ] || continue
                [ "$RC" != 0 ] && [ "$RC" != 3 ] || bad "$kind at call $n ($line): exit status $RC"
                later="$(sed -n "$((n + 1)),\$p" "$U/log" | grep -c '^otp set ')"
                [ "$later" = 0 ] || bad "$kind at call $n ($line): $later burn(s) after it"
            done
        done
    done
}

test_output_that_is_not_the_requested_value_is_refused() {
    local text
    for text in \
        '    field KEY_VALID (bits 0-3) = 0x1' \
        '    field KEY_VALID (bits 0-3) = 11' \
        '    field KEY_VALID (bits 0-3) = 1 2' \
        '    field KEY_VALID_X (bits 0-3) = 1' \
        '    field KEY_INVALID (bits 8-11) = 1' \
        $'    field KEY_VALID (bits 0-3) = 1\n    field KEY_VALID (bits 0-3) = 1' \
        'BOOT_FLAGS1.KEY_VALID = 0x1' \
        '    VALUE 0x000001'; do
        new_unit 0 1
        printf '%s\n' "$text" >"$U/override"
        FAULT=(STUB_OVERRIDE_SEL=BOOT_FLAGS1.KEY_VALID STUB_OVERRIDE_FILE="$U/override")
        run "$PHRASES_P4" P4
        FAULT=()
        expect_nothing_burned
    done
    # A key row that is another row's, or holds two values.
    for text in $'ROW 0x0081: OTP_DATA_BOOTKEY0_1 (ECC)\n    VALUE 0x0a03' \
        $'ROW 0x0080: OTP_DATA_BOOTKEY0_0 (ECC)\n    VALUE 0x0a03\n    VALUE 0x0a03'; do
        new_unit 0 1
        printf '%s\n' "$text" >"$U/override"
        FAULT=(STUB_OVERRIDE_SEL=BOOTKEY0_0 STUB_OVERRIDE_FILE="$U/override")
        run "$PHRASES_P4" P4
        FAULT=()
        expect_nothing_burned
    done
}

test_value_wider_than_its_field_is_refused() {
    # "2" for a one-bit fuse must not count as "already set".
    new_unit 0 1
    printf '    field SECURE_BOOT_ENABLE (bit 0) = 2\n' >"$U/override"
    FAULT=(STUB_OVERRIDE_SEL=CRIT1.SECURE_BOOT_ENABLE STUB_OVERRIDE_FILE="$U/override")
    run "$PHRASES_RETRO" P4
    FAULT=()
    expect_stopped
    expect_burns "$KI"
    expect_out "cannot parse the value of CRIT1.SECURE_BOOT_ENABLE"
}

test_ecc_warning_on_a_key_row_is_refused() {
    new_unit 0 1
    FAULT=(STUB_WARN_SEL=BOOTKEY0_9)
    run "$PHRASES_P4" P4
    FAULT=()
    expect_nothing_burned
    expect_out "BOOTKEY0_9"
}

test_legitimate_readout_variants_are_accepted() {
    # picotool 2.2.0 prints ECC rows with the check bits on top.
    new_unit 0 1
    FAULT=(STUB_ECC_STYLE=2.2.0)
    run "$PHRASES_P4" P4
    expect_rc 0
    expect_burns "$KI" "$SBE" "$DBG"
    # Redundant copies that disagree: the voted value still counts.
    new_unit 0 1
    FAULT=(STUB_WARN_SEL=BOOT_FLAGS1.KEY_VALID)
    run "$PHRASES_P4" P4
    FAULT=()
    expect_rc 0
    expect_burns "$KI" "$SBE" "$DBG"
    # Other CRIT1 bits already set do not get in the way.
    new_unit $((0x70)) 1
    run "$PHRASES_P4" P4
    expect_rc 0
    expect_burns "$KI" "$SBE" "$DBG"
    # KEY_INVALID partly set by an interrupted run is completed.
    new_unit 0 $((1 | 0x2 << 8))
    run "$PHRASES_P4" P4
    expect_rc 0
    expect_burns "$KI" "$SBE" "$DBG"
}

test_key_invalid_burn_that_does_not_stick_stops_before_secure_boot() {
    local stuck
    new_unit 0 1
    FAULT=(STUB_NOSTICK=BOOT_FLAGS1.KEY_INVALID)
    run "$PHRASES_P4" P4
    FAULT=()
    expect_stopped
    expect_burns "$KI"
    expect_out "did not stick"
    for stuck in 0x2 0x6 0xc; do
        new_unit 0 1
        FAULT=(STUB_STICK_SEL=BOOT_FLAGS1.KEY_INVALID STUB_STICK_VALUE="$stuck")
        run "$PHRASES_P4" P4
        FAULT=()
        expect_stopped
        expect_burns "$KI"
    done
}

test_secure_boot_or_debug_burn_that_does_not_stick_is_an_error() {
    new_unit 0 1
    FAULT=(STUB_NOSTICK=CRIT1.SECURE_BOOT_ENABLE)
    run "$PHRASES_P4" P4
    expect_stopped
    expect_burns "$KI" "$SBE"
    new_unit 0 1
    FAULT=(STUB_NOSTICK=CRIT1.DEBUG_DISABLE)
    run "$PHRASES_P4" P4
    FAULT=()
    expect_stopped
    expect_burns "$KI" "$SBE" "$DBG"
    expect_no_out "RESULT: locked-down"
}

test_burn_that_errors_after_writing_is_reported() {
    new_unit 0 1
    FAULT=(STUB_SET_ERROR=CRIT1.SECURE_BOOT_ENABLE)
    run "$PHRASES_P4" P4
    FAULT=()
    expect_stopped
    expect_burns "$KI" "$SBE"
    expect_out "Burns attempted in this stage before it stopped: BOOT_FLAGS1.KEY_INVALID CRIT1.SECURE_BOOT_ENABLE."
}

test_key_state_changing_between_burns_is_caught() {
    local reg value
    for reg in "BOOT_FLAGS1 $((0xE03))" "BOOT_FLAGS1 $((0xF01))" "BOOTKEY0_3 1"; do
        value="${reg#* }"
        reg="${reg% *}"
        new_unit 0 1
        FAULT=(STUB_AFTER_SET=BOOT_FLAGS1.KEY_INVALID STUB_AFTER_REG="$reg" STUB_AFTER_VALUE="$value")
        run "$PHRASES_P4" P4
        FAULT=()
        expect_stopped
        expect_burns "$KI"
    done
}

test_unconfirmed_gate_stops_there() {
    local input
    for input in "" $'\n' $'n\n' $'burn p4-keys\n' $'BURN P4\n'; do
        new_unit 0 1
        run "$input" P4
        expect_nothing_burned
    done
    new_unit 0 1
    run $'BURN P4-KEYS\nno\n' P4
    expect_stopped
    expect_burns "$KI"
    expect_out "that fuse was not burned"
    expect_no_out "no fuses touched"
}

test_declining_debug_without_the_flag_fails() {
    local answer
    for answer in "" $'n\n' $'y\n' $'N\n'; do
        new_unit 0 1
        run $'BURN P4-KEYS\nBURN P4\n'"$answer" P4
        expect_stopped
        expect_burns "$KI" "$SBE"
        expect_no_out "RESULT: locked-down"
    done
    # A variable cannot stand in for the flag.
    new_unit 0 1
    FAULT=(LEAVE_DEBUG_OPEN=1 leave_debug_open=1)
    run $'BURN P4-KEYS\nBURN P4\n' P4
    FAULT=()
    expect_stopped
    expect_burns "$KI" "$SBE"
}

test_flag_leaves_debug_open_and_says_so_in_summary_and_status() {
    new_unit 0 1
    run $'BURN P4-KEYS\nBURN P4\n' P4 "$FLAG"
    expect_rc 3
    expect_burns "$KI" "$SBE"
    expect_out "NOT A LOCKED-DOWN PRODUCTION UNIT"
    expect_out "DEBUG IS OPEN"
    expect_no_out "RESULT: locked-down"
    # Running again without the flag asks for the debug burn and completes.
    run $'BURN P4-DEBUG\n' P4
    expect_rc 0
    expect_burns "$DBG"
    # With the flag on a unit whose debug is already closed, nothing is amiss.
    run "" P4 "$FLAG"
    expect_rc 0
    expect_burns
}

test_near_miss_arguments_are_rejected() {
    local args
    for args in "P4 --leave-debug-open" "P4 $FLAG=1" "P4 --LEAVE-DEBUG-OPEN-NOT-FOR-PRODUCTION" "P4 -f" \
        "P4 $FLAG extra" "P1 $FLAG" "P2 $FLAG" "P3 $FLAG" "P5 $FLAG" "$FLAG P4" "$FLAG"; do
        new_unit 0 1
        # shellcheck disable=SC2086 # split into arguments on purpose
        run "$PHRASES_P4" $args
        expect_stopped
        expect_burns
        [ ! -s "$U/log" ] || bad "picotool was called for '$args'"
    done
}

test_retrofit_of_a_secure_boot_unit_does_only_the_missing_burns() {
    new_unit 1 1
    run "$PHRASES_RETRO" P4
    expect_rc 0
    expect_burns "$KI" "$DBG"
    expect_read_back
    new_unit 5 1 # debug already closed by the old P5
    run $'BURN P4-KEYS\n' P4
    expect_rc 0
    expect_burns "$KI"
    new_unit 1 $((0xE01))
    run $'BURN P4-DEBUG\n' P4
    expect_rc 0
    expect_burns "$DBG"
    new_unit 1 1
    run $'BURN P4-KEYS\n' P4 "$FLAG"
    expect_rc 3
    expect_burns "$KI"
}

test_rerun_on_a_fully_provisioned_unit_burns_nothing() {
    new_unit 0 1
    run "$PHRASES_P4" P4
    expect_rc 0
    run "" P4
    expect_rc 0
    expect_burns
    expect_out "RESULT: locked-down production unit"
}

test_device_selection_still_applies() {
    local bad_sel
    for bad_sel in "-f" "--bus 1" "--bus 1 --address" "--vid 1 --pid 2"; do
        new_unit 0 1
        FAULT=(PICOTOOL_DEVICE_SEL="$bad_sel")
        run "$PHRASES_P4" P4
        FAULT=()
        expect_nothing_burned
        [ ! -s "$U/log" ] || bad "picotool was called with selection '$bad_sel'"
    done
}

# ---- P2 then P4, P5, usage --------------------------------------------------
test_blank_board_through_p2_and_p4() {
    local i
    new_unit 0 0
    for i in {0..15}; do set_fuse "BOOTKEY0_$i" 0; done
    run $'BURN P2\n' P2
    expect_rc 0
    expect_burns LOAD
    [ "$(fuse CRIT1)" = 0 ] || bad "P2 set CRIT1 = $(fuse CRIT1)"
    run "" P3
    expect_rc 0
    expect_burns
    run "$PHRASES_P4" P4
    expect_rc 0
    expect_burns "$KI" "$SBE" "$DBG"
}

test_p2_rerun_checks_the_key_instead_of_assuming_it() {
    new_unit 0 1
    run "" P2
    expect_rc 0
    expect_burns
    expect_out "Verified: slot 0 is the only valid boot key"
    expect_bound
}

# An interrupted 'otp load' can leave KEY_VALID set over blank or partial rows.
test_p2_rerun_on_a_board_without_the_whole_key_is_an_error() {
    local i
    new_unit 0 1
    for i in {0..15}; do set_fuse "BOOTKEY0_$i" 0; done
    run "" P2
    expect_stopped
    expect_burns
    expect_out "BOOTKEY0_0 reads 0x0000"
    expect_no_out "Continue to P3"

    new_unit 0 1
    set_fuse BOOTKEY0_15 0
    run "" P2
    expect_stopped
    expect_burns
    expect_out "BOOTKEY0_15 reads 0x0000"
    expect_no_out "Continue to P3"
}

test_p2_rerun_with_a_second_valid_key_slot_is_an_error() {
    new_unit 0 3
    run $'BURN P2\n' P2
    expect_stopped
    expect_burns
    expect_out "must be exactly 0x1"
    expect_no_out "Continue to P3"
}

test_p5_declined_on_a_complete_unit() {
    new_unit 5 $((0xE01))
    run $'n\nn\n' P5
    expect_rc 0
    expect_burns
    expect_out "RESULT: locked-down production unit"
    expect_out "PICOBOOT: NOT disabled"
}

test_p5_both_items_burn_and_read_back() {
    new_unit 5 $((0xE01))
    run $'y\nBURN P5-GLITCH\ny\nBURN P5-PICOBOOT\n' P5
    expect_rc 0
    expect_burns "CRIT1.GLITCH_DETECTOR_ENABLE 1" "CRIT1.GLITCH_DETECTOR_SENS 2" "$PBT"
    expect_read_back
    expect_bound
    expect_out "PICOBOOT: disabled"
    run "" P5
    expect_rc 0
    expect_burns
}

test_p5_does_not_offer_picoboot_disable_before_p4_is_complete() {
    local start
    # secure boot off; spare slots open; debug open (with or without the flag
    # having been used at P4); foreign key valid.
    for start in "4 $((0xE01))" "5 1" "1 $((0xE01))" "5 $((0xE03))"; do
        # shellcheck disable=SC2086 # two words on purpose
        new_unit $start
        run $'n\ny\nBURN P5-PICOBOOT\n' P5
        expect_rc 3
        expect_burns
        expect_out "NOT offered"
        expect_out "NOT A LOCKED-DOWN PRODUCTION UNIT"
    done
    new_unit 5 $((0xE01))
    set_fuse BOOTKEY0_0 1
    run $'n\ny\nBURN P5-PICOBOOT\n' P5
    expect_rc 3
    expect_burns
}

test_p5_read_failure_stops_before_a_burn() {
    new_unit 5 $((0xE01))
    FAULT=(STUB_OVERRIDE_SEL=BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC STUB_OVERRIDE_FILE=/dev/null)
    run $'n\ny\nBURN P5-PICOBOOT\n' P5
    FAULT=()
    expect_nothing_burned
}

test_no_stage_prints_usage() {
    new_unit 0 1
    run ""
    expect_rc 1
    expect_out "Usage: scripts/provision_production.sh"
    expect_out "$FLAG"
    expect_no_out "set -euo pipefail"
    [ ! -s "$U/log" ] || bad "picotool was called without a stage"
}

# ---- runner -----------------------------------------------------------------
passed=0
failed=0
for t in $(declare -F | sed -n 's/^declare -f \(test_.*\)/\1/p'); do
    [ -z "${1:-}" ] || [[ "$t" == *"$1"* ]] || continue
    failures=0
    FAULT=()
    OUT=""
    "$t"
    if [ "$failures" -eq 0 ]; then
        passed=$((passed + 1))
        echo "ok   $t"
    else
        failed=$((failed + 1))
        echo "FAIL $t ($failures assertion(s))"
    fi
done
echo "provision tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ] && [ "$passed" -gt 0 ]
