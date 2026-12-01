#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
destination="$ROOT/tests/fixtures/images"
[[ ! -e $destination ]] || { echo "Fixtures already exist: $destination" >&2; exit 1; }
source "$ROOT/scripts/private_loop.sh"
python=${FIXTURE_PYTHON:-python3}
"$python" "$ROOT/scripts/fixture_data.py" create "$work/files"
mkdir "$work/result"
for variant in F1 F2 F3 F4; do
    out="$work/result/$variant"
    mkdir "$out"
    [[ ! -e $image ]] || exit 1
    truncate -s 64M "$image"
    fs=ext4
    opts=(-b 4096 -I 256)
    case "$variant" in
        F2) opts=(-b 1024 -I 128);;
        F3) opts+=(-O ^64bit,^metadata_csum,^metadata_csum_seed);;
        F4) fs=ext3;;
    esac
    regular_image && [[ -z $(sudo -n losetup -j "$image") ]] || exit 1
    echo "format $variant: mkfs.$fs ${opts[*]} $image"
    "mkfs.$fs" -q -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "${opts[@]}" "$image"
    attach_image
    mount_image
    sudo -n install -d -o "$(id -u)" -g "$(id -g)" "$mnt/study"
    cp -r "$work/files/." "$mnt/study/"
    sync -f "$mnt"
    unmount_image
    detach_image
    cp --sparse=always "$image" "$work/before.img"
    "$python" "$ROOT/scripts/fixture_data.py" record "$work/files" "$work/before.img" "$out" "$variant"
    attach_image
    mount_image
    our_mount || exit 1
    for file in "$work/files/"*; do rm -- "$mnt/study/${file##*/}"; done
    sync -f "$mnt"
    unmount_image
    detach_image
    "$python" "$ROOT/scripts/fixture_data.py" finish "$image" "$out"
    zstd -q -19 "$work/before.img" -o "$out/before.img.zst"
    zstd -q -19 "$image" -o "$out/deleted.img.zst"
    rm -- "$work/before.img" "$image"
done
mkdir -p "$(dirname "$destination")"
[[ ! -e $destination ]]
mv -T "$work/result" "$destination"
du -sh "$destination"
