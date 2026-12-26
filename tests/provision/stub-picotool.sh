#!/usr/bin/env bash
# Stand-in for picotool, used only by run.sh. It never touches USB: the fuses
# are lines "ROW=value" in $STUB_STATE, and every invocation is appended to
# $STUB_LOG. It emulates the subcommands provision_production.sh uses, with the
# output layout of picotool's "otp get" and with OTP semantics (bits only go
# from 0 to 1). The STUB_* variables inject faults.
# STUB-PICOTOOL-MARKER
set -euo pipefail
: "${STUB_STATE:?}" "${STUB_LOG:?}"

printf '%s\n' "$*" >>"$STUB_LOG"
mapfile -t logged <"$STUB_LOG"
call=${#logged[@]}

args=()
while [ "$#" -gt 0 ]; do
    case "$1" in
    --bus | --address | --ser) shift 2 ;;
    -n) shift ;;
    *) args+=("$1") && shift ;;
    esac
done

if [ "${STUB_FAIL_AT:-0}" = "$call" ]; then
    echo "ERROR: Communication with RP2350 device failed"
    exit 1
fi

# selector -> register, row address, low bit, high bit
declare -A field_of=(
    [CRIT1.SECURE_BOOT_ENABLE]="CRIT1 0x40 0 0"
    [CRIT1.SECURE_DEBUG_DISABLE]="CRIT1 0x40 1 1"
    [CRIT1.DEBUG_DISABLE]="CRIT1 0x40 2 2"
    [CRIT1.GLITCH_DETECTOR_ENABLE]="CRIT1 0x40 4 4"
    [CRIT1.GLITCH_DETECTOR_SENS]="CRIT1 0x40 5 6"
    [BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC]="BOOT_FLAGS0 0x48 18 18"
    [BOOT_FLAGS1.KEY_VALID]="BOOT_FLAGS1 0x4b 0 3"
    [BOOT_FLAGS1.KEY_INVALID]="BOOT_FLAGS1 0x4b 8 11"
)

declare -A fuse=()
while IFS='=' read -r k v; do fuse[$k]=$v; done <"$STUB_STATE"
save() {
    local k
    for k in "${!fuse[@]}"; do echo "$k=${fuse[$k]}"; done >"$STUB_STATE"
}

print_one() {
    local sel="$1" reg row lo hi val i
    if [ "${STUB_OVERRIDE_SEL:-}" = "$sel" ]; then
        cat "$STUB_OVERRIDE_FILE"
        return
    fi
    if [[ "$sel" =~ ^BOOTKEY0_([0-9]+)$ ]]; then
        i=${BASH_REMATCH[1]}
        val=${fuse[$sel]:-0}
        printf 'ROW 0x%04x: OTP_DATA_%s (ECC) (Part %d/16)\n' $((0x80 + i)) "$sel" $((i + 1))
        if [ "${STUB_ECC_STYLE:-}" = 2.2.0 ]; then
            printf '    VALUE 0x2a%04x\n' "$val"
        else
            printf '    VALUE 0x%04x\n' "$val"
        fi
        if [ "${STUB_WARN_SEL:-}" = "$sel" ]; then
            echo "    RAW_VALUE=0x000001 (WARNING - ECC IS INVALID)"
        fi
        echo
        return
    fi
    # Like picotool: a selector that matches nothing prints nothing.
    [ -n "${field_of[$sel]:-}" ] || return 0
    read -r reg row lo hi <<<"${field_of[$sel]}"
    val=${fuse[$reg]:-0}
    printf 'ROW 0x%04x: OTP_DATA_%s\n    ' "$row" "$reg"
    if [ "${STUB_WARN_SEL:-}" = "$sel" ]; then
        printf "RAW_VALUE=0x%06x;0x000000 (WARNING - REDUNDANT ROWS AREN'T\nEQUAL)" "$val"
    fi
    printf '\n    VALUE 0x%06x\n\n' "$val"
    if [ "$lo" = "$hi" ]; then
        printf '    field %s (bit %d) = %x\n' "${sel#*.}" "$lo" $(((val >> lo) & 1))
    else
        printf '    field %s (bits %d-%d) = %x\n' "${sel#*.}" "$lo" "$hi" \
            $(((val >> lo) & ((1 << (hi - lo + 1)) - 1)))
    fi
}

case "${args[0]:-} ${args[1]:-}" in
"load "*) ;; # flashing the firmware: nothing to emulate
"otp get")
    if [ "${STUB_GARBAGE_AT:-0}" = "$call" ]; then
        case "${STUB_GARBAGE_KIND:-junk}" in
        junk) printf 'ROW 0x0040\n    something = 0x1\n    VALUE banana\n' ;;
        empty) ;;
        truncated)
            full="$(print_one "${args[2]}")"
            printf '%s' "${full%=*}="
            [[ "${args[2]}" != BOOTKEY0_* ]] || printf '\n'
            ;;
        esac
        exit 0
    fi
    for sel in "${args[@]:2}"; do print_one "$sel"; done
    # A read that fails although what it printed looks fine.
    [ "${STUB_STATUS_AT:-0}" != "$call" ] || exit 1
    ;;
"otp set")
    sel=${args[2]}
    read -r reg _ lo hi <<<"${field_of[$sel]}"
    value=$((args[3]))
    width=$((hi - lo + 1))
    if ((value >> width)); then
        echo "ERROR: Value to set does not fit in field"
        exit 1
    fi
    mask=$((((1 << width) - 1) << lo))
    old=${fuse[$reg]:-0}
    new=$(((old & ~mask) | (value << lo)))
    if ((old & ~new)); then
        echo "ERROR: Cannot clear bits in OTP row(s)"
        exit 1
    fi
    if [ "${STUB_NOSTICK:-}" != "$sel" ]; then
        if [ "${STUB_STICK_SEL:-}" = "$sel" ]; then
            new=$((old | ((STUB_STICK_VALUE << lo) & mask)))
        fi
        fuse[$reg]=$new
    fi
    # A change made by someone else while the script waits at its next gate.
    if [ "${STUB_AFTER_SET:-}" = "$sel" ]; then
        fuse[${STUB_AFTER_REG}]=${STUB_AFTER_VALUE}
    fi
    save
    if [ "${STUB_SET_ERROR:-}" = "$sel" ]; then
        echo "ERROR: The RP2350 device returned an error"
        exit 1
    fi
    ;;
"otp load")
    file=${args[2]}
    i=0
    while read -r v; do
        fuse[BOOTKEY0_$i]=$((${fuse[BOOTKEY0_$i]:-0} | v))
        i=$((i + 1))
    done < <(jq -r '.bootkey0 as $k | range(16) | $k[2 * .] + 256 * $k[2 * . + 1]' "$file")
    fuse[BOOT_FLAGS1]=$((${fuse[BOOT_FLAGS1]:-0} | $(jq -r '.boot_flags1.key_valid // 0' "$file")))
    fuse[CRIT1]=$((${fuse[CRIT1]:-0} | $(jq -r '.crit1.secure_boot_enable // 0' "$file")))
    save
    ;;
*)
    echo "stub picotool: unexpected invocation: ${args[*]}" >&2
    exit 64
    ;;
esac
