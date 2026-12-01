#!/usr/bin/env bash
# Supplement the fixed matrix with sparse, unwritten, deep and double-indirect maps.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
bin=${1:-"$ROOT/target/debug/necrofs"}
[[ $(id -u) != 0 && -f $bin && -x $bin ]] || { echo "Run as an ordinary user with a built executable" >&2; exit 1; }
source "$ROOT/scripts/private_loop.sh"
for variant in F1 F4; do
    zstd -qd "$ROOT/tests/fixtures/images/$variant/before.img.zst" -o "$image"
    attach_image
    mount_image
    our_mount || exit 1
    sudo -n install -d -o "$(id -u)" -g "$(id -g)" "$mnt/maps"
    python3 - "$mnt/maps" <<'PY'
from pathlib import Path
import sys
base = Path(sys.argv[1])
with (base / "sparse").open("wb") as f:
    for i in range(12):
        f.seek(i * 65536)
        f.write(bytes([i + 1]) * 4096)
    f.truncate(900000)
with (base / "large").open("wb") as f:
    for i in range(1280):
        f.write(bytes([1 + i % 251]) * 4096)
PY
    if [[ $variant == F1 ]]; then fallocate -l 1M "$mnt/maps/unwritten"; fi
    (cd "$mnt/maps" && sha256sum *) > "$work/hashes"
    sync -f "$mnt"
    unmount_image
    detach_image
    chmod 444 "$image"
    original=$(sha256sum "$image")
    "$bin" inspect --source "$image" --live-tree --json > "$work/report"
    python3 - "$work" "$variant" <<'PY'
import json
from pathlib import Path
import subprocess
import sys
work = Path(sys.argv[1])
files = {entry["path"]: entry for entry in json.loads((work / "report").read_text())["live_tree"]}
for line in (work / "hashes").read_text().splitlines():
    digest, name = line.split()
    assert files["/maps/" + name]["sha256"] == digest
name, marker = ("sparse", "(ETB0)") if sys.argv[2] == "F1" else ("large", "(DIND)")
stat = subprocess.check_output(["debugfs", "-R", "stat /maps/" + name, work / "disk.img"], text=True)
assert marker in stat, stat
if sys.argv[2] == "F1":
    assert any(run["unwritten"] for run in files["/maps/unwritten"]["runs"])
print(sys.argv[2], marker, "sparse and large file hashes match")
PY
    [[ $(sha256sum "$image") == "$original" ]]
    rm -- "$image"
done
