#!/usr/bin/env bash
# Explicit L3 gate. Run as an ordinary user with non-interactive sudo.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
bin=${1:-"$ROOT/target/debug/necrofs"}
source "$ROOT/scripts/private_loop.sh"
zstd -qd "$ROOT/tests/fixtures/images/F1/deleted.img.zst" -o "$image"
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
before=$(sha256sum "$image")
for src in "$loop" "$image" "$mnt"; do
    for flag in --target --catalog --log --plugin-work-dir; do
        expect_code 20 --source "$src" "$flag" "$mnt/nonexistent/child"
    done
    # Real scan and dump must refuse writes on any alias before creating a catalog.
    code=0
    sudo -n "$bin" scan --source "$src" --catalog "$mnt/catalog" > "$work/result" 2>&1 || code=$?
    [[ $code == 20 ]]
    code=0
    sudo -n "$bin" dump --source "$src" --catalog "$work/unused" --target "$mnt/out" > "$work/result" 2>&1 || code=$?
    [[ $code == 20 && ! -e $work/unused ]]
    expect_code 0 --source "$src" --json --target "$work/safe"
done
unmount_image
[[ $(sha256sum "$image") == "$before" ]]
mount_image rw
for src in "$loop" "$image" "$mnt"; do
    code=0
    sudo -n "$bin" scan --source "$src" --catalog "$work/unused" > "$work/result" 2>&1 || code=$?
    [[ $code == 22 && ! -e $work/unused ]]
    expect_code 22 --source "$src" --json
    expect_code 0 --source "$src" --force-live --json
    python3 -c 'import json,sys; assert "LIVE_SOURCE" in json.load(open(sys.argv[1]))["warnings"]' "$work/result"
    expect_code 20 --source "$src" --force-live --catalog "$mnt/catalog"
done
unmount_image
detach_image
echo "L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached."
