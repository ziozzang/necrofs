#!/bin/sh
# Try necrofs on a real disk device: a disk image made here, attached read-only.
#
#   NECROFS_DEVICE_TEST=throwaway-machine sh scripts/device_test_unix.sh [recover|headless|unplug|in-use]
#
#   recover   a partition of an attached disk is inspected, scanned and recovered
#   headless  the same for a disk without a partition table and primary superblock
#   unplug    the disk is taken away during a scan, attached again and scanned again,
#             and an interrupted full scan goes on from its progress file (macOS)
#   in-use    the machine's own system disk is judged to be in use. The system is only
#             asked about it; no byte of it is read (macOS)
#
# This attaches and detaches a virtual disk and may call sudo. It refuses to run
# unless NECROFS_DEVICE_TEST says the machine is a throwaway test machine.
# Build first: cargo build --release --bin necrofs --example portable_tool
set -eu

if [ "${NECROFS_DEVICE_TEST:-}" != "throwaway-machine" ]; then
    echo "refusing to run: this attaches a virtual disk and may use sudo." >&2
    echo "On a throwaway test machine only, set NECROFS_DEVICE_TEST=throwaway-machine." >&2
    exit 2
fi

mode=${1:-recover}
bin=${NECROFS_BIN:-target/release/necrofs}
tool=${NECROFS_TOOL:-target/release/examples/portable_tool}
work=$(mktemp -d)
os=$(uname -s)
dev=""

attach() {
    case "$os" in
        Darwin)
            hdiutil attach -readonly -nomount -imagekey diskimage-class=CRawDiskImage "$1" |
                awk 'NR==1 {print $1}'
            ;;
        Linux)
            sudo -n losetup --find --show --read-only "$1"
            ;;
        *)
            echo "unsupported system $os" >&2
            exit 2
            ;;
    esac
}

detach() {
    case "$os" in
        Darwin) hdiutil detach ${2:-} "$1" >/dev/null ;;
        Linux) sudo -n losetup --detach "$1" ;;
    esac
}

# Take the disk away while it is being read. macOS refuses to eject a disk that
# is in use, even with -force, so stop the helper process that serves the image:
# reads then fail the way they do when a cable is pulled.
unplug() {
    if [ "$os" = "Darwin" ]; then
        helper=$(hdiutil info | awk -v dev="$1" '
            /^=+$/ {pid = ""}
            /^process ID/ {pid = $NF}
            $1 == dev {print pid; exit}')
        if [ -n "$helper" ]; then
            sudo -n kill -9 "$helper"
            return
        fi
        echo "no helper process found for $1, trying a forced eject" >&2
    fi
    detach "$1" -force
}

cleanup() {
    if [ -n "$dev" ]; then detach "$dev" -force 2>/dev/null || true; fi
    # Files written through sudo belong to root.
    $as_reader rm -rf "$work"
}
as_reader=""
trap cleanup EXIT

# Run necrofs, through sudo when the device node is not readable by this user.
# What it writes then belongs to root, so the comparison runs the same way.
run() {
    if [ -n "$dev" ] && [ ! -r "$dev" ]; then as_reader="sudo -n"; fi
    $as_reader "$bin" "$@"
}
check() {
    $as_reader "$tool" verify "$@"
}
# Wait up to two minutes until a scan run with --agent, whose output goes to the given file,
# hashes its source for the second time: by then the journal results are in the progress file.
wait_for_second_hash() {
    tries=0
    while [ "$tries" -lt 1200 ] && ! awk '
        /"phase":"free_block_sweep"/ { swept = 1 }
        swept && /"phase":"source_hash_bytes"/ { found = 1; exit }
        END { exit !found }' "$1" 2>/dev/null; do
        sleep 0.1
        tries=$((tries + 1))
    done
}

if [ "$mode" = "recover" ]; then
    "$tool" make-disk "$work/disk.img"
    before=$("$tool" sha256 "$work/disk.img")
    dev=$(attach "$work/disk.img")
    echo "attached as $dev"

    run devices >"$work/devices.json"
    grep -q "$(basename "$dev")" "$work/devices.json" || {
        echo "the attached disk is missing from the device list" >&2
        cat "$work/devices.json" >&2
        exit 1
    }
    run devices --source "$dev" >"$work/regions.json"
    cat "$work/regions.json"
    grep -q '"fs":"ext4"' "$work/regions.json"
    grep -q '"mounted":false' "$work/regions.json"

    # Without a choice the tool must ask for one, not guess.
    if run inspect --source "$dev" >/dev/null 2>"$work/refused.txt"; then
        echo "inspect accepted a whole disk without a region" >&2
        exit 1
    fi
    grep -q -- "--partition 2" "$work/refused.txt"

    run inspect --source "$dev" --partition 2 --json
    run scan --quick --source "$dev" --partition 2 --json
    run scan --source "$dev" --partition 2 --catalog "$work/case.sqlite" --json
    run dump --source "$dev" --partition 2 --catalog "$work/case.sqlite" --target "$work/out"
    check "$work/out"

    if [ "$os" = "Darwin" ]; then
        # /dev/diskN and /dev/rdiskN are the same disk.
        other=$(echo "$dev" | sed 's#/dev/disk#/dev/rdisk#')
        run inspect --source "$other" --partition 2 --json >/dev/null
    fi

    detach "$dev"
    dev=""
    after=$("$tool" sha256 "$work/disk.img")
    [ "$before" = "$after" ] || {
        echo "the virtual disk changed: $before -> $after" >&2
        exit 1
    }
    echo "PASS: recovered through the device path. The virtual disk is unchanged."
    exit 0
fi

if [ "$mode" = "headless" ]; then
    "$tool" make-disk "$work/headless.img" --headless
    before=$("$tool" sha256 "$work/headless.img")
    dev=$(attach "$work/headless.img")
    run devices --source "$dev" >"$work/regions.json"
    cat "$work/regions.json"
    grep -q 'PRIMARY_SUPERBLOCK_MISSING' "$work/regions.json"
    run inspect --source "$dev" --offset 2097152 --json >"$work/inspect.json"
    grep -q '"superblock_source":"backup in group' "$work/inspect.json"
    run dump --source "$dev" --offset 2097152 --catalog "$work/case.sqlite" --target "$work/out"
    check "$work/out" --headless
    detach "$dev"
    dev=""
    after=$("$tool" sha256 "$work/headless.img")
    [ "$before" = "$after" ] || {
        echo "the virtual disk changed: $before -> $after" >&2
        exit 1
    }
    echo "PASS: recovered through a backup superblock from a disk without a partition table."
    exit 0
fi

if [ "$mode" = "in-use" ]; then
    # The startup volume is APFS: a synthesized disk whose container lies on a partition
    # of a physical disk. Both must be judged to be in use, and doctor must still end with 0.
    root=$(diskutil info -plist / | plutil -extract ParentWholeDisk raw -)
    store=$(diskutil info -plist / | plutil -extract APFSPhysicalStores.0.APFSPhysicalStore raw - | sed 's/s[0-9]*$//')
    for disk in "$root" "$store"; do
        echo "asking about /dev/$disk"
        "$bin" doctor --source "/dev/$disk" >"$work/doctor.json"
        cat "$work/doctor.json"
        grep -q '"ready":false' "$work/doctor.json"
        grep -q '"access":"refused"' "$work/doctor.json"
        grep -q 'LIVE_SOURCE' "$work/doctor.json"
    done
    echo "PASS: the system disk is judged to be in use, by its own name and by the disk that holds it."
    exit 0
fi

if [ "$mode" = "unplug" ]; then
    # A disk large enough that hashing it takes several seconds.
    "$tool" make-disk "$work/big.img" --pad-mib 3072
    length=$((64 * 1024 * 1024 + 3072 * 1024 * 1024))
    dev=$(attach "$work/big.img")
    run devices --source "$dev" >"$work/before.json"

    set +e
    (
        run scan --source "$dev" --offset 2097152 --length "$length" \
            --catalog "$work/interrupted.sqlite" --json >"$work/interrupted.json" 2>"$work/interrupted.txt"
        echo $? >"$work/interrupted.rc"
    ) &
    sleep 2
    unplug "$dev"
    wait
    set -e
    dev=""
    rc=$(cat "$work/interrupted.rc")
    cat "$work/interrupted.txt"
    [ "$rc" = "23" ] || {
        echo "a scan of an unplugged disk ended with $rc, expected 23 (source gone)" >&2
        exit 1
    }
    [ ! -e "$work/interrupted.sqlite" ] || {
        echo "an interrupted scan left a catalog behind" >&2
        exit 1
    }

    dev=$(attach "$work/big.img")
    echo "attached again as $dev"
    run devices --source "$dev" --same-as "$work/before.json" >"$work/again.json"
    if grep -q '"same_disk":"different"' "$work/again.json"; then
        echo "the same disk was judged to be a different one" >&2
        exit 1
    fi
    run scan --source "$dev" --offset 2097152 --length "$length" \
        --catalog "$work/resumed.sqlite" --json >"$work/resumed.json"
    cat "$work/resumed.json"
    grep -q '"candidates":9' "$work/resumed.json"
    grep -q '"verified":9' "$work/resumed.json"
    run dump --source "$dev" --offset 2097152 --length "$length" \
        --catalog "$work/resumed.sqlite" --target "$work/out"
    check "$work/out"

    # Take the disk away again, this time after the scan has kept its progress
    # (while it hashes the source a second time). The same command then goes on from there.
    set +e
    (
        run scan --source "$dev" --offset 2097152 --length "$length" \
            --catalog "$work/continued.sqlite" --agent >"$work/cut.json" 2>"$work/cut.txt"
        echo $? >"$work/cut.rc"
    ) &
    wait_for_second_hash "$work/cut.json"
    unplug "$dev"
    wait
    set -e
    dev=""
    rc=$(cat "$work/cut.rc")
    [ "$rc" = "23" ] || {
        cat "$work/cut.txt"
        echo "the second unplugged scan ended with $rc, expected 23 (source gone)" >&2
        exit 1
    }
    [ -e "$work/continued.sqlite.progress" ] || {
        echo "the progress file is gone" >&2
        exit 1
    }
    dev=$(attach "$work/big.img")
    echo "attached a third time as $dev"
    run scan --source "$dev" --offset 2097152 --length "$length" \
        --catalog "$work/continued.sqlite" --json >"$work/continued.json"
    cat "$work/continued.json"
    grep -q '"resumed":true' "$work/continued.json"
    grep -q '"verified":9' "$work/continued.json"
    detach "$dev"
    dev=""
    echo "PASS: unplugging stopped the scan with exit code 23, the scan after plugging in again matches, and an interrupted scan went on."
    exit 0
fi

echo "usage: device_test_unix.sh [recover|headless|unplug|in-use]" >&2
exit 2
