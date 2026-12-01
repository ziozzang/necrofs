#!/usr/bin/env bash
# Generate three independent kernel scenarios; recovery never reads a mounted image.
set -euo pipefail
[[ $(id -u) != 0 ]] || { echo "Run as an ordinary user" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
source "$ROOT/scripts/private_loop.sh"
dest="$ROOT/tests/fixtures/stage5"
[[ ! -e $dest ]]
mkdir "$work/result"
for scenario in S2 S3 S7; do
    out="$work/result/$scenario"
    mkdir "$out"
    zstd -qd "$ROOT/tests/fixtures/images/F1/before.img.zst" -o "$image"
    chmod 600 "$image"
    attach_image
    mount_image rw,nodiscard
    our_mount
    case $scenario in
        S2)
            # Fill spare space before unlink, forcing the replacement into the old map.
            avail=$(df --output=avail -B4096 "$mnt" | tail -1)
            fallocate -l "$(((avail - 12) * 4096))" "$mnt/study/spacer"
            sync -f "$mnt"
            rm "$mnt/study/large.npy"
            sync -f "$mnt"
            dd if=/dev/zero bs=4096 count=128 status=none | tr '\0' 'X' > "$mnt/study/replacement"
            ;;
        S3)
            rm -- "$mnt/study/"*
            sync -f "$mnt"
            # Reuse names so churn does not grow directories into the code blocks.
            python3 - "$mnt/study" <<'PY'
import os, subprocess, sys
from pathlib import Path
p = Path(sys.argv[1])
names = [p / f"tick-{n}" for n in range(64)]
for _ in range(900):
    for name in names:
        name.touch()
    fd = os.open(p, os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)
    # Force each group of timestamp changes into a separately committed transaction.
    subprocess.run(["sync", "-f", str(p)], check=True)
PY
            ;;
        S7)
            python3 - "$mnt/study" <<'PY'
import os, sys
from pathlib import Path
p = Path(sys.argv[1])
with (p / "fragmented.py").open("wb") as a, (p / "spacer").open("wb") as b:
    for i in range(12):
        for file in (a,b):
            file.write((f"print({i:04})\n".encode().ljust(16, b" ") * 65536))
            file.flush()
            os.fsync(file.fileno())
PY
            sync -f "$mnt"
            unmount_image
            detach_image
            debugfs -R 'stat /study/fragmented.py' "$image" > "$out/stat.txt"
            debugfs -R "dump /study/fragmented.py $work/gold" "$image"
            attach_image
            mount_image rw,nodiscard
            our_mount
            rm "$mnt/study/fragmented.py"
            ;;
    esac
    sync -f "$mnt"
    unmount_image
    detach_image
    python3 "$ROOT/scripts/stage5_oracle.py" "$image" "$out" "$work"
    zstd -q -15 "$image" -o "$out/deleted.img.zst"
    rm "$image"
done
mv -T "$work/result" "$dest"
