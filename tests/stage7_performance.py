"""Time a fresh scan including two source hashes and both free-space sweeps."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from fixed_images import sha


def main(binary):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        image = root / "ten-gib.img"
        with image.open("xb") as f:
            f.truncate(10 << 30)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-b", "4096", image], check=True)
        code = root / "probe.py"
        code.write_bytes(b"print('stage seven performance probe')\n" * 7)
        for cmd in [f"write {code} /probe.py", "rm /probe.py"]:
            subprocess.run(
                ["debugfs", "-w", "-R", cmd, image], check=True, capture_output=True
            )
        image.chmod(0o444)
        before = sha(image)
        start = time.monotonic()
        db = root / "catalog"
        result = subprocess.run(
            [binary, "scan", "--source", image, "--catalog", db, "--json"],
            capture_output=True,
            check=True,
            timeout=300,
        )
        seconds = time.monotonic() - start
        report = json.loads(result.stdout)
        print(
            json.dumps(
                dict(
                    seconds=seconds,
                    allocated_bytes=image.stat().st_blocks * 512,
                    logical_bytes=image.stat().st_size,
                    **report,
                )
            ),
            flush=True,
        )
        assert not report["warnings"] and report["source_sha256"] == before == sha(
            image
        )
        with sqlite3.connect(db) as conn:
            rows = [
                json.loads(r[0])
                for r in conn.execute("SELECT record_json FROM candidates")
            ]
        assert any(r["content_sha256"] == sha(code) for r in rows)
        assert seconds < 300


if __name__ == "__main__":
    main(sys.argv[1])
