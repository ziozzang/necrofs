#!/usr/bin/env bash
# Explicit Linux integration test with one new read-only loop backed by a fixture.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
bin="$ROOT/target/debug/necrofs"
source "$ROOT/scripts/private_loop.sh"
zstd -qd "$ROOT/tests/fixtures/images/F1/deleted.img.zst" -o "$image"
before=$(sha256sum "$image")
regular_image
loop=$(sudo -n losetup --read-only --find --show --nooverlap "$image")
our_loop
[[ $(sudo -n losetup --noheadings --raw -O RO "$loop") == 1 ]]
"$bin" devices > "$work/devices.json"
source_path=$(python3 - "$work/devices.json" "$loop" "$image" <<'PY'
import json
import os
import sys

with open(sys.argv[1]) as f:
    [row] = [d for d in json.load(f)["devices"] if d["source"] == sys.argv[2]]
assert row["size_bytes"] == os.stat(sys.argv[3]).st_size and not row["usb"]
print(row["source"])
PY
)
our_loop
sudo -n "$bin" inspect --source "$source_path" --json > "$work/inspect.json"
python3 - "$work/inspect.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    report = json.load(f)
assert report["source_kind"] == "BlockDevice" and not report["mounted_rw"]
PY
detach_image
[[ $(sha256sum "$image") == "$before" ]]
echo "PASS: listed read-only loop selected and inspected; detached; backing SHA-256 unchanged."
