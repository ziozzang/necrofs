#!/usr/bin/env bash
# Explicit L3 gate. Run as an ordinary user with non-interactive sudo.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
bin=${1:-"$ROOT/target/debug/necrofs"}
[[ $(id -u) != 0 && -f $bin && -x $bin ]] || { echo "Run as an ordinary user with a built executable" >&2; exit 1; }
source "$ROOT/scripts/private_loop.sh"
zstd -qd "$ROOT/tests/fixtures/images/F1/deleted.img.zst" -o "$image"
before=$(sha256sum "$image")
attach_image
mount_image ro,noload
expect_code() {
    local expected=$1 actual=0
    shift
    sudo -n "$bin" inspect "$@" > "$work/result" 2>&1 || actual=$?
    if [[ $actual != "$expected" ]]; then
        cat "$work/result" >&2
        echo "expected $expected; got $actual: $*" >&2
        return 1
    fi
}
ln -s missing "$work/unresolved"
for src in "$loop" "$image" "$mnt"; do
    for flag in --target --catalog --log --plugin-work-dir; do
        expect_code 20 --source "$src" "$flag" "$mnt/nonexistent/child"
    done
    expect_code 20 --source "$src" --target "$work/unresolved/"
    expect_code 20 --source "$src" --target "$image"
    expect_code 20 --source "$src" --plugin-work-dir "$work"
    # Real scan and dump must refuse writes on any alias before creating a catalog.
    code=0
    sudo -n "$bin" scan --source "$src" --catalog "$mnt/catalog" > "$work/result" 2>&1 || code=$?
    [[ $code == 20 ]]
    for target in "$mnt/out" "$work" "$work/unresolved/"; do
        code=0
        sudo -n "$bin" dump --source "$src" --catalog "$work/unused" --target "$target" > "$work/result" 2>&1 || code=$?
        [[ $code == 20 && ! -e $work/unused ]]
        grep -Fxq "necrofs: unsafe output: $target" "$work/result"
    done
    expect_code 0 --source "$src" --json --target "$work/safe"
    [[ ! -e $work/safe && ! -L $work/safe ]]
    case "$src" in
        "$loop") kind=BlockDevice ;;
        "$image") kind=ImageFile ;;
        "$mnt") kind=MountedPath ;;
    esac
    PYTHONPATH="$ROOT/tests" python3 - "$work/result" "$image" "$kind" <<'PYREPORT'
import json
import sys
from fixed_images import validate_clean_report
with open(sys.argv[1]) as report:
    validate_clean_report(json.load(report), sys.argv[2], sys.argv[3])
PYREPORT
done
# Check a real bind of the read-only fixture in a throwaway private namespace.
# Covering the workspace hides the backing pathname and exercises the loop status lookup.
# The bind disappears when the namespace exits, including on test failure.
our_mount
(
    alias_dir=$(mktemp -d "$ROOT/.fixture-alias-XXXXXXXX")
    trap 'rm -f -- "$alias_dir/source"; rmdir -- "$alias_dir"' EXIT
    ln -- "$image" "$alias_dir/source"
    sudo -n unshare --mount --propagation private bash -eu -c '
        mount --bind "$1" "$2"
        [[ ! -e "$2/disk.img" ]]
        "$3" inspect --source "$2" --json
        code=0
        "$3" inspect --source "$2" --target "$4" >/dev/null || code=$?
        [[ $code == 20 ]]
    ' _ "$mnt" "$work" "$bin" "$alias_dir/source"
) > "$work/result"
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["source_kind"] == "MountedPath" and r["mounted_rw"] is False' "$work/result"
# A safe sibling shares a staging parent with the source mount.
"$bin" dump --source "$image" --catalog "$work/catalog.sqlite" --target "$work/restored"
[[ -f $work/restored/manifest.json ]]
unmount_image
[[ $(sha256sum "$image") == "$before" ]]
mount_image rw
for src in "$loop" "$image" "$mnt"; do
    code=0
    sudo -n "$bin" scan --source "$src" --catalog "$work/unused" > "$work/result" 2>&1 || code=$?
    [[ $code == 22 && ! -e $work/unused ]]
    code=0
    sudo -n "$bin" dump --source "$src" --catalog "$work/unused" --target "$work/new" > "$work/result" 2>&1 || code=$?
    [[ $code == 22 && ! -e $work/unused && ! -e $work/new ]]
    expect_code 22 --source "$src" --json
    expect_code 0 --source "$src" --force-live --json
    python3 -c 'import json,sys; assert "LIVE_SOURCE" in json.load(open(sys.argv[1]))["warnings"]' "$work/result"
    expect_code 20 --source "$src" --force-live --catalog "$mnt/catalog"
done
unmount_image
detach_image
echo "L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached."
