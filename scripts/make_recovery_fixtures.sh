#!/usr/bin/env bash
# Derive additional real-kernel scenarios from the frozen pre-deletion images.
set -euo pipefail
[[ $(id -u) != 0 ]] || { echo "Run as an ordinary user" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
source "$ROOT/scripts/private_loop.sh"
dest="$ROOT/tests/fixtures/recovery"
[[ ! -e $dest ]]
mkdir "$work/result"
for variant in F1 F2 F3 F4; do
    for scenario in S4 S6 S8; do
        [[ $scenario != S8 || $variant == F1 ]] || continue
        src="$ROOT/tests/fixtures/images/$variant"
        [[ ! -e $image ]]
        zstd -qd "$src/before.img.zst" -o "$image"
        chmod 600 "$image"
        attach_image
        mount_image rw,nodiscard
        our_mount
        if [[ $scenario == S6 ]]; then
            # Remove a nested tree; retain an independent path prefix in the oracle.
            sudo -n mkdir "$mnt/experiment"
            sudo -n mv "$mnt/study" "$mnt/experiment/"
            sync -f "$mnt"
            our_mount
            sudo -n rm -r -- "$mnt/experiment"
        else
            rm -- "$mnt/study/"*
        fi
        sync -f "$mnt"
        if [[ $scenario == S8 ]]; then
            touch "$mnt/study/new-live.txt"
            sync -f "$mnt"
        fi
        out="$work/result/$variant-$scenario"
        mkdir "$out"
        if [[ $scenario == S4 ]]; then
            our_mount && regular_image
            cp --sparse=always "$image" "$work/snapshot.img"
        fi
        unmount_image
        detach_image
        if [[ $scenario == S4 ]]; then mv "$work/snapshot.img" "$image"; fi
        python3 - "$src/expected.json" "$image" "$out" "$scenario" <<'PY'
import hashlib, json, subprocess, sys, re
from pathlib import Path
src, image, out, scenario = sys.argv[1:]
gold = json.loads(Path(src).read_text())
oracle = {"variant": gold["variant"], "scenario": scenario,
          "files": [{k: v for k,v in f.items() if k in ("path","sha256","inode","size")}
                    for f in gold["files"]]}
for f in oracle["files"]:
    if scenario == "S6":
        f["path"] = "/experiment" + f["path"]
if scenario == "S4":
    header = subprocess.check_output(["dumpe2fs", "-h", image], text=True)
    assert "needs_recovery" in header
if scenario == "S8":
    stat = subprocess.check_output(["debugfs", "-R", "stat /study/new-live.txt", image], text=True)
    ino = int(re.search(r"Inode:\s+(\d+)", stat)[1])
    gen = int(re.search(r"Generation:\s+(\d+)", stat)[1])
    old = next(f for f in gold["files"] if f["inode"] == ino)
    assert gen != int(re.search(r"Generation:\s+(\d+)", old["debugfs_stat"])[1])
    oracle["live_reuse"] = {"ino": ino, "generation": gen}
with open(image, "rb") as stream:
    oracle["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
Path(out, "expected.json").write_text(json.dumps(oracle, indent=2) + "\n")
PY
        zstd -q -19 "$image" -o "$out/deleted.img.zst"
        rm -- "$image"
    done
done
mv -T "$work/result" "$dest"
du -sh "$dest"
