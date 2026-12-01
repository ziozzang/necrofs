"""Build short rings inside a disposable real filesystem; independent bitwise CRC oracle."""
import json
import struct
import subprocess
import tempfile
from pathlib import Path
import sys

from fixed_images import ROOT, FIX, run, sha

MAGIC = 0xc03b3998
UUID = bytes(range(16))
BS = 4096


def crc(data, state=0xffffffff):
    for byte in data:
        state ^= byte
        for _ in range(8):
            state = (state >> 1) ^ (0x82f63b78 if state & 1 else 0)
    return state


def build(path, feature, commit, corrupt, *, revoke=None, damage=None):
    addresses = [int(run("debugfs", "-R", f"bmap <8> {i}", path)) for i in range(9)]
    ring = [bytearray(BS) for _ in addresses]
    seq = 17
    struct.pack_into(">8I", ring[0], 0, MAGIC, 4, 0, BS, len(ring), 1, seq + 1, 0)
    struct.pack_into(">I", ring[0], 0x28, feature)
    ring[0][48:64] = UUID
    ring[1][4:8] = b"data"
    ring[2][:4] = b"more"
    if commit:
        struct.pack_into(">3I", ring[3], 0, MAGIC, 2, seq)
    desc = ring[-1]
    struct.pack_into(">3I", desc, 0, MAGIC, 1, seq)
    pos = 12
    for index, flags in [(1, 1), (2, 10)]:
        value = crc(struct.pack(">I", seq) + ring[index], crc(UUID))
        if feature & 16:
            tag = struct.pack(">4I", 80 + index, flags, 0, value)
        else:
            tag = struct.pack(">IHH", 80 + index, value & 0xffff, flags)
            if feature & 2:
                tag += bytes(4)
            if feature & 8:
                tag += bytes(2)
        desc[pos:pos+len(tag)] = tag
        pos += len(tag)
        if not flags & 2:
            desc[pos:pos+16] = UUID
            pos += 16
    if damage == "missing_last":
        # Zero is a legal legacy tag with no LAST_TAG bit.
        desc[12:] = bytes(BS-12)
    if revoke is not None:
        ring[4][:] = ring[3]
        ring[3] = bytearray(BS)
        stride = 8 if feature & 2 else 4
        struct.pack_into(">4I", ring[3], 0, MAGIC, 5, seq, 16 + stride)
        ring[3][16:16+stride] = revoke.to_bytes(stride, "big")
        if damage == "revoke_count":
            struct.pack_into(">I", ring[3], 12, 17)
        if feature & 24:
            struct.pack_into(">I", ring[3], BS-4, crc(ring[3], crc(UUID)))
    if feature & 24:
        struct.pack_into(">I", desc, BS-4, crc(desc, crc(UUID)))
        if commit:
            control = ring[3 if revoke is None else 4]
            struct.pack_into(">I", control, 16, crc(control, crc(UUID)))
        ring[0][80] = 4
        struct.pack_into(">I", ring[0], 252, crc(ring[0][:1024]))
    if damage == "super_checksum":
        ring[0][252] ^= 1
    if damage == "descriptor_checksum":
        desc[-1] ^= 1
    if damage == "revoke_checksum":
        ring[3][-1] ^= 1
    if corrupt:
        ring[2][7] ^= 1
    with path.open("r+b") as stream:
        for home, data in zip(addresses, ring):
            stream.seek(home * BS)
            stream.write(data)


def main(binary):
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
        img = Path(tmp) / "synthetic.img"
        subprocess.run(["zstd", "-qd", FIX/"F3/deleted.img.zst", "-o", img], check=True)
        for feature in (0, 2, 8, 10, 18):
            for committed, corrupt in [(True, False), (False, False), (True, True)]:
                img.chmod(0o600)
                build(img, feature, committed, corrupt)
                img.chmod(0o444)
                before = sha(img)
                j = json.loads(run(binary, "journal", "--source", img, "--json"))
                assert sha(img) == before
                tx, = j["transactions"]
                a, b = tx["copies"]
                assert tx["committed"] == committed
                assert [a["fs_block"], b["fs_block"]] == [81, 82]
                assert [a["jblk"], b["jblk"]] == [1, 2] and a["first_word"] == MAGIC
                if feature & 24:
                    assert a["csum_ok"] and b["csum_ok"] == (not corrupt)
        for feature, revoke in [(1, 81), (19, 2**32 + 81)]:
            img.chmod(0o600)
            build(img, feature, True, False, revoke=revoke)
            journal = json.loads(run(binary, "journal", "--source", img, "--json"))
            tx, = journal["transactions"]
            assert tx["committed"] and tx["revoked"] == [revoke]
        for feature, revoke, damage, expected in [
            (19, 81, "revoke_count", "partial revoke entry"),
            (19, 81, "revoke_checksum", "invalid revoke checksum"),
            (0, None, "missing_last", "lacks LAST_TAG"),
            (18, None, "super_checksum", "superblock checksum"),
            (32, None, "fast_commit", "cannot safely replay"),
            (18, None, "descriptor_checksum", "invalid descriptor checksum"),
        ]:
            build(img, feature, True, False, revoke=revoke, damage=damage)
            if damage == "fast_commit":
                with img.open("r+b") as stream:
                    stream.seek(1024 + 0x60)
                    word, = struct.unpack("<I", stream.read(4))
                    stream.seek(-4, 1)
                    stream.write(struct.pack("<I", word | 4))
            result = subprocess.run([binary, "timeline" if damage == "fast_commit" else "journal",
                                     "--source", img, "--json"], capture_output=True, text=True)
            if damage in ("super_checksum", "fast_commit"):
                assert result.returncode != 0 and expected in result.stderr, result
            else:
                assert result.returncode == 0, result.stderr
                journal = json.loads(result.stdout)
                assert any(expected in w for w in journal["warnings"]), (damage, journal["warnings"])
                assert not any(t["copies"] for t in journal["transactions"])
            print(damage, "checked")
        print("Synthetic rings: five tag layouts, wrap, escape, missing commit and checksum mismatch.")


if __name__ == "__main__":
    main(sys.argv[1])
