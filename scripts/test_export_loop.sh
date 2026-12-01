#!/usr/bin/env bash
# Exercise destructive confirmation only on a loop tied to our own disposable file.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
bin=${1:-"$ROOT/target/debug/necrofs"}
[[ $# -le 1 || ( $# == 2 && $2 == --unmounted-only ) ]] || exit 2
[[ $(id -u) != 0 && -f $bin && -x $bin ]]
source "$ROOT/scripts/private_loop.sh"
zstd -qd "$ROOT/tests/fixtures/images/F1/deleted.img.zst" -o "$work/source"
chmod 444 "$work/source"
source_hash=$(sha256sum "$work/source")
truncate -s 8M "$image"
attach_image
dump() {
    our_loop || return 1
    sudo -n "$bin" dump --source "$work/source" --catalog "$work/catalog" --target-kind block --target "$loop" "$@"
}
refuse() {
    local code=0
    "$@" > "$work/result" 2>&1 || code=$?
    [[ $code == 20 ]] || { cat "$work/result"; echo "expected 20, got $code"; return 1; }
}
confirm=(--i-understand-this-erases "$loop")
before=$(sha256sum "$image")
refuse dump "${confirm[@]}"
[[ $(sha256sum "$image") == "$before" && ! -e $work/catalog ]]
detach_image
truncate -s 32M "$image"
attach_image
confirm=(--i-understand-this-erases "$loop")
# Each extra attachment must remain read-only and name the exact fixture file.
with_readonly_loop() (
    local backing=$1
    shift
    [[ -f $backing && ! -L $backing && $(realpath "$backing") == "$backing" && $backing == "$work/"* ]]
    local other
    other=$(sudo -n losetup --find --show --read-only "$backing")
    our_extra() {
        [[ $other =~ ^/dev/loop[0-9]+$ && $other != "$loop" && -b $other ]] &&
            [[ $(sudo -n losetup --noheadings --raw -O BACK-FILE "$other") == "$backing" ]]
    }
    trap 'our_extra && sudo -n losetup -d "$other"' EXIT
    our_extra
    "$@" "$other"
)
shared_refusal() { refuse dump --dry-run; }
with_readonly_loop "$image" shared_refusal
before=$(sha256sum "$image")
refuse dump
refuse dump --agent
refuse dump --i-understand-this-erases "$loop/"
agent_code=0
dump --agent "${confirm[@]}" > "$work/agent-result" || agent_code=$?
[[ $agent_code == 22 ]]
python3 - "$work/agent-result" <<'PYTEST'
import json, sys
from pathlib import Path
last = json.loads(Path(sys.argv[1]).read_text().splitlines()[-1])
assert last["needs_human"] and last["error"]["code"] == "HUMAN_REQUIRED"
PYTEST
refuse dump --size 64MiB "${confirm[@]}"
our_loop
refuse sudo -n "$bin" dump --source "$image" --catalog "$work/unused" --target-kind block --target "$loop" "${confirm[@]}"
[[ $(sha256sum "$image") == "$before" ]]
dump --dry-run
[[ $(sha256sum "$image") == "$before" && ! -e $work/catalog ]]
# Trace the cache invalidation on our claimed output fd before independent readback.
our_loop
touch "$work/cache.trace"
sudo -n strace -y -e trace=fsync,ioctl,openat -o "$work/cache.trace" "$bin" dump \
    --source "$work/source" --catalog "$work/catalog" --target-kind block --target "$loop" \
    --json "${confirm[@]}" > "$work/report.json"
python3 - "$work/cache.trace" "$loop" <<'PYTEST'
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines()
fd = "<" + sys.argv[2] + ">"
sync = next(i for i, line in enumerate(lines) if line.startswith("fsync(") and fd in line and line.endswith("= 0"))
flush = next((i for i, line in enumerate(lines) if i > sync and fd in line and "BLKFLSBUF" in line and line.endswith("= 0")), None)
assert flush is not None, "no successful BLKFLSBUF after fsync on the output loop"
assert any('"' + sys.argv[2] + '"' in line and "O_RDONLY" in line for line in lines[flush+1:])
PYTEST
if [[ ${2:-} == --unmounted-only ]]; then
    detach_image
    debugfs -R 'cat /manifest.json' "$image" > "$work/on-disk.json"
    python3 - "$work/report.json" "$work/on-disk.json" <<'PYTEST'
import json, sys
from pathlib import Path
report, on_disk = (json.loads(Path(p).read_text()) for p in sys.argv[1:])
assert report == on_disk and len(report["files"]) == 9
assert all(row["ok"] for row in report["files"])
PYTEST
    [[ $(sha256sum "$work/source") == "$source_hash" ]]
    echo "PASS: confirmation, capacity, overlap and cache-flushed readback on private unmounted loops."
    exit 0
fi
mount_image ro,noload
our_mount
sudo -n /usr/bin/python3 -I - "$mnt" <<'PY'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
rows = json.loads((root / "manifest.json").read_text())["files"]
assert len(rows) == 9
for row in rows:
    with (root / row["output"]).open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == row["content_sha256"]
PY
nested_refusal() {
    local nested=$1
    refuse sudo -n "$bin" dump --source "$image" --catalog "$work/unused" --target-kind block --target "$nested" --dry-run
    grep -Fq 'mounted or overlapping block target' "$work/result"
}
our_mount
with_readonly_loop "$mnt/files/study/large.npy" nested_refusal
refuse dump "${confirm[@]}"
unmount_image
detach_image
[[ $(sha256sum "$work/source") == "$source_hash" ]]
# Verify the confidence flags in the filesystem written to a disposable block target.
check_confidence() {
    local test=$1 label=$2 mode=$3
    local source="$work/$label"
    python3 "$ROOT/tests/$test.py" "--${mode}fixture" "$source"
    local hash
    hash=$(sha256sum "$source")
    attach_image
    our_loop
    sudo -n "$bin" dump --source "$source" --catalog "$source.db" \
        --target-kind block --target "$loop" --i-understand-this-erases "$loop"
    mount_image ro,noload
    our_mount
    sudo -n cat "$mnt/manifest.json" | python3 "$ROOT/tests/$test.py" "--${mode}manifest"
    unmount_image
    detach_image
    [[ $(sha256sum "$source") == "$hash" ]]
}
check_confidence confidence uncertain ""
check_confidence export_confidence stale ""
check_confidence export_confidence interrupted magic-
check_confidence export_confidence truncated interval-
echo "PASS: 9 file hashes, missing/mismatched confirmation, insufficient capacity, source overlap, shared and nested loop backing, mounted refusal, detached."
