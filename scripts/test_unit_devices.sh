#!/usr/bin/env bash
# Check every filesystem probe made by the Rust unit-test process.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "$PWD/.gate-unit-XXXXXXXX")
trap 'rm -f "$tmp/trace"; rmdir "$tmp"' EXIT
unit=$(cargo test --locked --bin necrofs --no-run --message-format=json | python3 -c '
import json, sys
print(next(m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable") and m["profile"]["test"]))
')
strace -f -qq -e trace=%file -o "$tmp/trace" "$unit" "$@"
if grep -E '"/dev/(loop|block/|sd[a-z]|nvme|dm-|md[0-9]|vd[a-z])' "$tmp/trace"; then
    echo "unit test consulted the host device tree" >&2
    exit 1
fi
