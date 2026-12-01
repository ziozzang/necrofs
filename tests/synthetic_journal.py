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


def build(path, feature, commit, corrupt):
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
    if feature & 24:
        struct.pack_into(">I", desc, BS-4, crc(desc, crc(UUID)))
        if commit:
            struct.pack_into(">I", ring[3], 16, crc(ring[3], crc(UUID)))
        ring[0][80] = 4
        struct.pack_into(">I", ring[0], 252, crc(ring[0][:1024]))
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
        print("Synthetic rings: five tag layouts, wrap, escape, missing commit and checksum mismatch.")


if __name__ == "__main__":
    main(sys.argv[1])
