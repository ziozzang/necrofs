#!/bin/sh
# A short check to run by hand on a real Mac. It reads only; it never writes to a disk.
#
#   sh scripts/mac_check.sh              build, portable tests, list the disks
#   sh scripts/mac_check.sh /dev/disk4   also list the regions of that disk (uses sudo)
#
# Attaching a test disk image is a separate script: scripts/device_test_unix.sh.
set -eu

echo "== system"
sw_vers
uname -m
rustc --version

echo "== build"
cargo build --release --locked

echo "== tests that run the same on every system"
cargo test --release --locked --test portable

echo "== unit tests of the macOS layer and the disk reader"
cargo test --release --locked --bin necrofs -- disk:: safety:: export::names::

echo "== disks as macOS reports them (nothing is opened)"
target/release/necrofs devices

if [ $# -ge 1 ]; then
    echo "== regions of $1, read from its own bytes (read-only, needs sudo)"
    sudo target/release/necrofs devices --source "$1"
    echo "Pick a region from the list, then for example:"
    echo "  sudo target/release/necrofs inspect --source $1 --partition N --json"
    echo "  sudo target/release/necrofs scan --quick --source $1 --partition N"
fi
echo "== done"
