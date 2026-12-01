#!/usr/bin/env bash
# Manually run the mixed-engine regression on a fresh, unmounted private loop.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
bin=${1:-"$ROOT/target/debug/necrofs"}
[[ $(id -u) != 0 && -x $bin ]]
source "$ROOT/scripts/private_loop.sh"
python3 "$ROOT/tests/stage6_disk.py" --fixture "$work/source"
before=$(sha256sum "$work/source")
truncate -s 32M "$image"
attach_image
our_loop
sudo -n "$bin" dump --source "$work/source" --catalog "$work/catalog" \
    --target-kind block --target "$loop" --i-understand-this-erases "$loop"
detach_image
python3 "$ROOT/tests/stage6_disk.py" --verify "$image"
[[ $(sha256sum "$work/source") == "$before" ]]
