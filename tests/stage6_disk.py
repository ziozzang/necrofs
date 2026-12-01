"""Build mixed journal/Git/Vim evidence and verify an unmounted export independently."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import zlib

from fixed_images import FIX, ROOT, run, sha

BS = 4096
PAYLOAD = b"recovered from a Git blob\n"
SWAP = b"b0VIM 9.0".ljust(BS, b"\0")


def fixture(image):
    run("zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", image)
    blob = f"blob {len(PAYLOAD)}".encode() + b"\0" + PAYLOAD
    end = image.stat().st_size // BS
    with image.open("r+b") as disk:
        for block, data in [(end - 2, zlib.compress(blob)), (end - 1, SWAP)]:
            assert "not in use" in run("debugfs", "-R", f"testb {block}", image)
            disk.seek(block * BS)
            disk.write(data.ljust(BS, b"\0"))
    image.chmod(0o444)


def verify(image):
    rows = json.loads(run("debugfs", "-R", "cat /manifest.json", image))["files"]
    expected = json.loads((FIX / "F1/expected.json").read_text())["files"]
    journal = [row for row in rows if row["engine"] == "journal"]
    assert all(row["ok"] for row in journal)
    assert {r["path"]: r["content_sha256"] for r in journal} == {
        r["path"]: r["sha256"] for r in expected
    }
    auxiliary = [row for row in rows if row["engine"] == "auxiliary"]
    assert len(auxiliary) == 2 and sum(bool(r.get("git_oid")) for r in auxiliary) == 1
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        for row in auxiliary:
            assert not row["ok"] and row["status"] == "UNVERIFIED"
            assert row["attributes"] is None
            data = PAYLOAD if row.get("git_oid") else SWAP
            path = Path(folder) / "recovered"
            run("debugfs", "-R", f'dump /{row["output"]} {path}', image)
            assert path.read_bytes() == data
            assert row["content_sha256"] == hashlib.sha256(data).hexdigest()
            path.unlink()


if __name__ == "__main__":
    if sys.argv[1] == "--fixture":
        fixture(Path(sys.argv[2]))
    elif sys.argv[1] == "--verify":
        verify(Path(sys.argv[2]))
    else:
        with tempfile.TemporaryDirectory(dir=ROOT) as work:
            work = Path(work)
            source, target = work / "source", work / "export"
            fixture(source)
            before = sha(source)
            run(sys.argv[1], "dump", "--source", source, "--catalog", work / "catalog",
                "--target-kind", "image", "--target", target)
            verify(target)
            assert sha(source) == before
