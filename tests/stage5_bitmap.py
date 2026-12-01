"""Keep uninitialized groups, backup metadata and cross-block HDF5 signatures distinct."""

import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, ROOT
from stage5 import dump


def main(binary):
    bs = 1024
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as work:
        work = Path(work)
        img = work / "copy.img"
        subprocess.run(
            ["zstd", "-qd", FIX / "F2/deleted.img.zst", "-o", img], check=True
        )
        with img.open("r+b") as f:

            def write(at, data):
                f.seek(at)
                f.write(data)

            def read(at, length):
                f.seek(at)
                return f.read(length)

            # This copy models a clean volume with no available journal. Mark a
            # backup-superblock group uninitialized, including its on-disk bitmap.
            (compat,) = struct.unpack("<I", read(1024 + 0x5C, 4))
            write(1024 + 0x5C, struct.pack("<I", compat & ~4))
            g = 3
            head = 1 + g * 8192
            bg = 2 * bs + g * 64
            (flags,) = struct.unpack("<H", read(bg + 18, 2))
            write(bg + 18, struct.pack("<H", flags | 2))
            (bitmap,) = struct.unpack("<I", read(bg, 4))
            write(bitmap * bs, b"\xff" * bs)
            code = b"import numpy as np\nprint(np.pi)\n"
            write(head * bs, code.ljust(bs, b"\0"))
            data = head + 2048
            write(data * bs, code.ljust(bs, b"\0"))
            # A complete HDF5 superblock with 2048 bytes of empty user block.
            hdf = data + 4
            image = bytearray(3072)
            at = 2048
            image[at : at + 8] = b"\x89HDF\r\n\x1a\n"
            image[at + 8 : at + 12] = bytes([2, 8, 8, 0])
            struct.pack_into("<QQQ", image, at + 12, at, (1 << 64) - 1, len(image))
            write(hdf * bs, image)
            printable = hdf + 8
            with_script = bytearray(image)
            with_script[:len(code)] = code
            write(printable * bs, with_script)
        rows = dump(binary, img, work / "out")
        by_start = {r["runs"][0]["physical"]: r for r in rows if r["runs"]}
        assert head not in by_start
        assert all(
            not (run["physical"] <= head < run["physical"] + run["length"])
            for row in rows
            for run in row["runs"]
        )
        assert by_start[data]["name"].endswith(".py")
        assert by_start[hdf]["size"] == len(image) and by_start[hdf]["name"].endswith(
            ".h5"
        )
        assert (work / "out/dump" / by_start[hdf]["output"]).read_bytes() == image
        row = by_start[printable]
        assert row["name"].endswith(".h5")
        assert (work / "out/dump" / row["output"]).read_bytes() == with_script
        assert all(not r["ok"] for r in rows)
        print(
            "BLOCK_UNINIT: surviving code and +2048 HDF5 carved; backup superblock excluded"
        )


if __name__ == "__main__":
    main(sys.argv[1])
