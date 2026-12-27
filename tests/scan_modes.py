"""Quick and full scans must agree on journal evidence and say what each one examined."""
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

from fixed_images import FIX, ROOT, sha

RECOVERY = FIX.parent / "recovery"
STAGE5 = FIX.parent / "stage5"


def unpack(archive, image):
    subprocess.run(["zstd", "-qdf", archive, "-o", image], check=True)


def call(binary, *args, code=0):
    proc = subprocess.run([binary, *args], capture_output=True)
    assert proc.returncode == code, (args, proc.returncode, proc.stderr[-400:])
    return proc


def report(binary, *args):
    return json.loads(call(binary, *args, "--json").stdout)


def journal_rows(catalog):
    with sqlite3.connect(f"file:{catalog}?mode=ro", uri=True) as conn:
        rows = [json.loads(r[0]) for r in conn.execute("SELECT record_json FROM candidates")]
    return {r["path"]: r["status"] for r in rows if r["engine"] == "journal"}


def stale_crash_copy(tmp):
    """A crash right after the deletion commit: home metadata still holds the old state."""
    image, before = tmp / "crash.img", tmp / "before.img"
    unpack(RECOVERY / "F1-S4/deleted.img.zst", image)
    unpack(FIX / "F1/before.img.zst", before)
    restored = 0
    with before.open("rb") as old, image.open("r+b") as new:
        old.seek(1024)
        superblock = old.read(1024)
        per_group = struct.unpack_from("<I", superblock, 0x28)[0]
        inode_size = struct.unpack_from("<H", superblock, 0x58)[0]
        old.seek(4096)
        block_map, inode_map, table = struct.unpack("<III", old.read(12))
        blocks = [1, block_map, inode_map, *range(table, table + per_group * inode_size // 4096)]
        for block in blocks:
            old.seek(block * 4096)
            new.seek(block * 4096)
            data = old.read(4096)
            if new.read(4096) != data:
                new.seek(block * 4096)
                new.write(data)
                restored += 1
    before.unlink()
    assert restored >= 4, restored  # descriptor, both bitmaps and the inode table
    image.chmod(0o444)
    return image


def crash_image_agrees(binary, tmp):
    image = stale_crash_copy(tmp)
    digest = sha(image)
    gold = json.loads((FIX / "F1/expected.json").read_text())
    catalog = tmp / "crash.sqlite"
    full = report(binary, "scan", "--source", image, "--catalog", catalog)
    assert full["verified"] == len(gold["files"]) and full["replayed_blocks"] > 0
    quick = report(binary, "scan", "--quick", "--source", image)
    assert quick["needs_recovery"] is True
    # The estimate reads the same committed journal state as the full scan.
    assert quick["metadata_view"] == full["metadata_view"] == "after_replay"
    assert quick["replayed_blocks"] == full["replayed_blocks"]
    deleted = quick["deleted_files"]
    assert deleted["count"] == deleted["named"] == len(gold["files"]), quick
    assert deleted["by_status"] == {"VERIFIED": len(gold["files"])}
    assert deleted["suspected_damage_count"] == 0
    listed = {f["path"]: f["status"] for f in quick["largest_files"]}
    expected = journal_rows(catalog)
    assert listed and all(expected[path] == status for path, status in listed.items())
    assert sha(image) == digest
    print("Crash copy with stale home metadata: quick and full scans agree on nine verified files.")


def kinds_are_reported_apart(binary, tmp):
    image = tmp / "kinds.img"
    # Nothing was deleted here. The journal only holds earlier maps of files that still exist.
    unpack(FIX / "F1/before.img.zst", image)
    image.chmod(0o444)
    quick = report(binary, "scan", "--quick", "--source", image)
    assert quick["deleted_files"]["count"] == 0
    assert quick["deleted_files"]["suspected_damage_ratio"] is None
    assert quick["live_files"]["count"] > 0
    assert quick["previous_versions"]["count"] > 0
    assert (
        quick["candidates"]
        == quick["live_files"]["count"] + quick["previous_versions"]["count"]
    )
    assert quick["conclusion"] == "NO_DELETED_FILES_IN_JOURNAL"
    text = call(binary, "scan", "--quick", "--source", image).stdout.decode()
    assert "Deleted files: 0" in text and "Previous versions of existing files: 4" in text
    image.chmod(0o644)
    # One deleted file is intact. Reused blocks of living files must not count against it.
    unpack(STAGE5 / "S7/deleted.img.zst", image)
    image.chmod(0o444)
    quick = report(binary, "scan", "--quick", "--source", image)
    assert quick["deleted_files"]["count"] == 1
    assert quick["deleted_files"]["suspected_damage_count"] == 0
    assert quick["deleted_files"]["by_status"] == {"VERIFIED": 1}
    assert quick["previous_versions"]["count"] == 5
    assert quick["conclusion"] == "DELETED_FILES_IN_JOURNAL"
    image.chmod(0o644)
    print("Deleted files and earlier versions of existing files are counted separately.")


def flags_and_coverage(binary, tmp):
    image = tmp / "flags.img"
    unpack(FIX / "F1/deleted.img.zst", image)
    image.chmod(0o444)
    usage = call(binary, "scan", "--quick", "--full", "--source", image, code=2)
    assert b"--quick" in usage.stderr and b"--full" in usage.stderr
    catalog = tmp / "flags.sqlite"
    full = report(binary, "scan", "--full", "--source", image, "--catalog", catalog)
    assert full["scan_kind"] == "full" and full["complete"] is True
    assert full["not_examined"] == [] and full["resumed"] is False
    assert full["examined"] == ["source_hash", "journal", "orphan_map", "free_block_sweep"]
    assert full["source_access"] == "unmounted" and full["superblock_source"] == "primary"
    assert full["deleted_files"] == 9 and full["previous_versions"] == 0
    # The default is the full scan, and a finished catalog is simply reopened.
    again = report(binary, "scan", "--source", image, "--catalog", catalog)
    assert again == full and not Path(str(catalog) + ".progress").exists()
    with sqlite3.connect(f"file:{catalog}?mode=ro", uri=True) as conn:
        assert conn.execute("SELECT * FROM scan_progress").fetchall() == [("full", 1, 1, 1, 0)]
        assert conn.execute("SELECT region_start,region_len FROM source").fetchone() == (0, 64 << 20)
    quick = report(binary, "scan", "--quick", "--source", image)
    assert quick["scan_kind"] == "quick" and quick["source_access"] == "unmounted"
    image.chmod(0o644)
    print("--quick and --full exclude each other; each report names its kind and coverage.")


MIB = 1 << 20


def partition_table(kind, parts):
    """First mebibyte of a disk: a partition table the scanner must not depend on."""
    head = bytearray(MIB)
    if kind == "mbr":
        for slot, (start, length) in enumerate(parts):
            entry = struct.pack("<B3sB3sII", 0, b"\xfe\xff\xff", 0x83, b"\xfe\xff\xff",
                                start // 512, length // 512)
            head[446 + 16 * slot:462 + 16 * slot] = entry
        head[510:512] = b"\x55\xaa"
    elif kind == "gpt":
        head[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xff\xff\xff", 1, 0xFFFFFFFF)
        head[510:512] = b"\x55\xaa"
        head[512:520] = b"EFI PART"
        for slot, (start, length) in enumerate(parts):
            at = 1024 + 128 * slot
            head[at:at + 16] = bytes.fromhex("af3dc60f838472478e793d69d8477de4")
            head[at + 32:at + 48] = struct.pack("<QQ", start // 512, (start + length) // 512 - 1)
    else:  # a destroyed table
        head[:] = bytes(range(256)) * (MIB // 256)
    return bytes(head)


def strip(value):
    """Drop the fields that name the selected bytes; everything else must be identical."""
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in ("source_state", "next_actions", "region")}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def without_pid(line):
    """A line of `strace -f -o` without its process number.

    strace pads the number to five columns, so a number of four digits is followed by two
    spaces. GitHub's machines have such numbers.
    """
    return line.split(maxsplit=1)[1]


for number in ("7", "4242 ", "31415", "1234567"):
    assert without_pid(number.ljust(5) + ' openat(AT_FDCWD, "a b", O_RDONLY) = 3') == (
        'openat(AT_FDCWD, "a b", O_RDONLY) = 3')


def reads_stay_inside(binary, disk, offset, length, tmp):
    probe = subprocess.run(["strace", "-o", "/dev/null", "true"], capture_output=True)
    if probe.returncode != 0:
        print("strace is not permitted here: the read range of the disk was not traced.")
        return
    log = tmp / "trace.log"
    subprocess.run(["strace", "-f", "-o", log, "-e", "trace=openat,pread64,read,close", binary,
                    "scan", "--quick", "--source", disk, "--offset", str(offset),
                    "--length", str(length)], check=True, capture_output=True)
    handle, reads = None, 0
    for line in log.read_text().splitlines():
        text = without_pid(line)
        if text.startswith("openat(") and f'"{disk}"' in text:
            assert "O_RDONLY" in text and "O_RDWR" not in text and "O_WRONLY" not in text, text
            handle = text.rsplit("= ", 1)[1].strip()
        elif handle and text.startswith(f"close({handle})"):
            handle = None
        elif handle and text.startswith(f"read({handle},"):
            raise AssertionError("sequential read on the disk: " + text)
        elif handle and text.startswith(f"pread64({handle},"):
            size, at = text.split(") = ")[0].rsplit(", ", 2)[1:]
            assert offset <= int(at) and int(at) + int(size) <= offset + length, text
            reads += 1
    assert reads > 100, reads
    print(f"All {reads} reads of the disk stayed inside the selected bytes.")


def disk_regions_match_partition_images(binary, tmp):
    first, second = tmp / "first.img", tmp / "second.img"
    unpack(FIX / "F1/deleted.img.zst", first)
    unpack(RECOVERY / "F2-S6/deleted.img.zst", second)
    size = first.stat().st_size
    parts = [(MIB, size), (MIB + size, second.stat().st_size)]
    gold = json.loads((FIX / "F1/expected.json").read_text())
    for kind in ("mbr", "gpt", "broken"):
        disk = tmp / f"disk-{kind}.img"
        with disk.open("wb") as out:
            out.write(partition_table(kind, parts))
            out.write(first.read_bytes())
            out.write(second.read_bytes())
        disk.chmod(0o444)
        digest = sha(disk)
        for image, (offset, length), explicit in [(first, parts[0], True), (second, parts[1], False)]:
            window = ["--offset", str(offset)] + (["--length", str(length)] if explicit else [])
            whole = ["--source", image]
            region = ["--source", disk, *window]
            names = f"{kind}-{offset}"
            a = report(binary, "scan", *whole, "--catalog", tmp / f"{names}-a.sqlite")
            b = report(binary, "scan", *region, "--catalog", tmp / f"{names}-b.sqlite")
            assert a["source_sha256"] == b["source_sha256"] == sha(image)
            assert strip(a) == strip(b) and a["candidates"] >= 9
            assert b["source_state"]["offset"] == offset
            rows = []
            for side in "ab":
                with sqlite3.connect(tmp / f"{names}-{side}.sqlite") as conn:
                    rows.append(conn.execute("SELECT record_json FROM candidates ORDER BY rowid").fetchall())
                    assert conn.execute("SELECT region_start,region_len FROM source").fetchone() == (
                        (0, length) if side == "a" else (offset, length))
            assert rows[0] == rows[1]
            for command in (["scan", "--quick"], ["journal"], ["timeline"], ["inspect"],
                            ["filter", "--catalog", tmp / "unused.sqlite"]):
                extra = [] if command[0] == "filter" else ["--json"]
                x = json.loads(call(binary, *command, *whole, *extra).stdout)
                y = json.loads(call(binary, *command, *region, *extra).stdout)
                assert strip(x) == strip(y), (kind, command)
            # A catalog made for other bytes of the disk, or for the partition image, is refused.
            wrong = call(binary, "scan", *region, "--catalog", tmp / f"{names}-a.sqlite", code=1)
            assert b"catalog describes bytes" in wrong.stderr, wrong.stderr
        out = tmp / f"out-{kind}"
        call(binary, "dump", "--source", disk, "--offset", str(MIB), "--length", str(size),
             "--catalog", tmp / f"{kind}-{MIB}-b.sqlite", "--target", out)
        manifest = json.loads((out / "manifest.json").read_text())
        for f in gold["files"]:
            row = next(r for r in manifest["files"] if r["path"] == f["path"])
            assert row["ok"] and sha(out / "files" / f["path"].lstrip("/")) == f["sha256"]
        plan = json.loads(call(binary, "plan", "--source", disk, "--offset", str(MIB), "--length",
                               str(size), "--target", tmp / f"planned-{kind}").stdout)
        for step in plan["steps"]:
            assert step["argv"][-4:] == ["--offset", str(MIB), "--length", str(size)], step
        # Without the offset there is no filesystem at the start of the disk. With a readable
        # table or filesystems found by their superblocks the answer names the choices (usage,
        # exit 2). An offset beyond the disk is a usage error as well.
        call(binary, "inspect", "--source", disk, code=2)
        call(binary, "inspect", "--source", disk, "--offset", str(disk.stat().st_size), code=2)
        call(binary, "inspect", "--source", disk, "--offset", str(MIB), "--length", str(size - 4096), code=1)
        if kind == "mbr":
            reads_stay_inside(binary, disk, MIB, size, tmp)
        assert sha(disk) == digest
        disk.chmod(0o644)
        disk.unlink()
    print("MBR, GPT and broken-table disks: a byte range gives the same results as the partition image.")


def damaged_metadata_uses_backups(binary, tmp):
    gold = json.loads((FIX / "F2/expected.json").read_text())
    intact = tmp / "intact.img"
    unpack(FIX / "F2/deleted.img.zst", intact)
    # 1 KiB blocks: the superblock is block 1 and the group descriptors are block 2.
    broken = tmp / "no-superblock.img"
    data = bytearray(intact.read_bytes())
    data[1024:2048] = bytes(1024)
    broken.write_bytes(data)
    broken.chmod(0o444)
    info = report(binary, "inspect", "--source", broken)
    assert info["superblock_source"] == "backup in group 1" and "BACKUP_SUPERBLOCK" in info["warnings"]
    quick = report(binary, "scan", "--quick", "--source", broken)
    assert quick["superblock_source"] == "backup in group 1"
    assert quick["deleted_files"]["count"] == len(gold["files"])
    assert quick["deleted_files"]["by_status"] == {"VERIFIED": len(gold["files"])}
    # Descriptors gone: the backup table locates the metadata, but its allocation flags can
    # be stale, so files in those groups are recovered without being called verified.
    data = bytearray(intact.read_bytes())
    data[2048:3072] = b"\xa5" * 1024
    lost = tmp / "no-descriptors.img"
    lost.write_bytes(data)
    lost.chmod(0o444)
    catalog, out = tmp / "lost.sqlite", tmp / "lost-out"
    full = report(binary, "scan", "--source", lost, "--catalog", catalog)
    notes = [w for w in full["warnings"] if w.startswith("BACKUP_GROUP_DESCRIPTOR")]
    assert "BACKUP_GROUP_DESCRIPTOR group 0 read from the backup in group 1" in notes and len(notes) == 8
    assert full["verified"] == 0 and full["deleted_files"] == len(gold["files"])
    call(binary, "dump", "--source", lost, "--catalog", catalog, "--target", out)
    manifest = json.loads((out / "manifest.json").read_text())
    for f in gold["files"]:
        row = next(r for r in manifest["files"] if r["path"] == f["path"])
        assert row["ok"] is False and row["status"] != "VERIFIED"
        assert sha(out / "files_partial" / f["path"].lstrip("/")) == f["sha256"]
    # Nothing left to continue from: every copy of the superblock is gone.
    data = bytearray(intact.read_bytes())
    for group in range(8):
        at = (group * 8192 + 1) * 1024
        data[at:at + 1024] = bytes(1024)
    dead = tmp / "dead.img"
    dead.write_bytes(data)
    failed = call(binary, "scan", "--quick", "--source", dead, code=1)
    assert b"missing Ext signature" in failed.stderr
    print("A lost superblock or descriptor table is replaced by its backup and reported.")


def main(binary):
    with tempfile.TemporaryDirectory(prefix=".gate-", dir=ROOT) as tmp:
        tmp = Path(tmp)
        crash_image_agrees(binary, tmp)
        kinds_are_reported_apart(binary, tmp)
        flags_and_coverage(binary, tmp)
        damaged_metadata_uses_backups(binary, tmp)
        disk_regions_match_partition_images(binary, tmp)


if __name__ == "__main__":
    main(sys.argv[1])
