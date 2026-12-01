#!/usr/bin/env bash
# Check every filesystem probe made by the Rust unit-test process.
set -euo pipefail
cd "$(dirname "$0")/.."
device_paths='"(/dev/(loop|sd[a-z]|nvme|dm-|md[0-9]|vd[a-z]|mmcblk|xvd[a-z]|sr[0-9]|(mapper|disk|block)(/|"))|/sys/(class/block|block|dev/block)(/|"))'
# Synthetic trace lines exercise the matcher without probing any named path.
for path in /dev/{mapper/data,mmcblk0p1,xvda,sr0,disk/by-id/x} /sys/{class/block,block,dev/block}; do
    if ! grep -Eq "$device_paths" <<< "openat(AT_FDCWD, \"$path\", O_RDONLY)"; then
        echo "device trace matcher missed $path" >&2
        exit 1
    fi
done
tmp=$(mktemp -d "$PWD/.gate-unit-XXXXXXXX")
trap 'rm -f "$tmp/trace"; rmdir "$tmp"' EXIT
unit=$(cargo test --locked --bin necrofs --no-run --message-format=json | python3 -c '
import json, sys
print(next(m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable") and m["profile"]["test"]))
')
strace -f -qq -e trace=%file -o "$tmp/trace" "$unit" "$@"
if grep -E "$device_paths" "$tmp/trace"; then
    echo "unit test consulted the host device tree" >&2
    exit 1
fi
