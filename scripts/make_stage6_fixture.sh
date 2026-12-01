#!/usr/bin/env bash
# Capture a kernel truncate and replacement write on a private loop image.
set -euo pipefail
[[ $(id -u) != 0 ]] || exit 1
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
source "$ROOT/scripts/private_loop.sh"
dest="$ROOT/tests/fixtures/stage6"
[[ ! -e $dest ]]
zstd -qd "$ROOT/tests/fixtures/images/F1/before.img.zst" -o "$image"
chmod 600 "$image"
attach_image
mount_image rw,nodiscard
our_mount
printf 'print("replacement")\n' > "$mnt/study/analyze.py"
sync -f "$mnt"
unmount_image
detach_image
mkdir "$work/result"
zstd -q -15 "$image" -o "$work/result/overwrite.img.zst"
mv -T "$work/result" "$dest"
