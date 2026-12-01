# Source from a bash script with ROOT set to the absolute repository path.
# Only fresh files inside this private directory can be formatted or attached.
export PATH="$PATH:/usr/sbin:/sbin" LC_ALL=C
# losetup --raw escapes bytes outside this portable pathname alphabet.
# Require a physical directory before allocating anything used by sudo.
if [[ ! ${ROOT:-} =~ ^/[a-zA-Z0-9._/-]+$ || ! -d $ROOT || $(realpath -- "$ROOT") != "$ROOT" ]]; then
    echo "Fixture root must be an existing absolute, portable directory path" >&2
    return 1
fi
work=$(mktemp -d "$ROOT/.fixture-XXXXXXXX")
image="$work/disk.img"
mnt="$work/mount"
loop=
mkdir "$mnt"
regular_image() {
    [[ -f $image && ! -L $image && $(realpath "$image") == "$work/disk.img" && $(stat -c %h "$image") == 1 ]]
}
our_loop() {
    regular_image && [[ $loop =~ ^/dev/loop[0-9]+$ && -b $loop ]] &&
        [[ $(sudo -n losetup --noheadings --raw -O BACK-FILE "$loop") == "$image" ]]
}
our_mount() {
    our_loop && [[ $(findmnt -rn -M "$mnt" -o SOURCE) == "$loop" ]]
}
attach_image() {
    regular_image || return 1
    loop=$(sudo -n losetup --find --show --nooverlap "$image")
    our_loop
}
mount_image() {
    our_loop && [[ $(realpath "$mnt") == "$work/mount" ]] && ! mountpoint -q "$mnt" || return 1
    echo "mount $loop ($image) -> $mnt"
    sudo -n mount -o "${1:-rw},nodev,nosuid,noexec" "$loop" "$mnt"
    our_mount
}
unmount_image() {
    our_mount || return 1
    sudo -n umount "$mnt"
}
detach_image() {
    our_loop && ! mountpoint -q "$mnt" || return 1
    sudo -n losetup -d "$loop"
    loop=
}
cleanup() {
    local result=$?
    trap - EXIT
    if mountpoint -q "$mnt"; then unmount_image || exit 1; fi
    if [[ -n $loop ]]; then detach_image || exit 1; fi
    [[ -d $work && ! -L $work && $work == "$ROOT"/.fixture-* ]] || exit 1
    rm -rf --one-file-system -- "$work"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
