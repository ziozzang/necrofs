"""Unprivileged safety gate for aliases and malformed images."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from fixed_images import FIX, ROOT, sha


def main(binary):
    with tempfile.TemporaryDirectory(prefix=".gate-", dir=ROOT) as tmp:
        root = Path(tmp)
        img = root / "source.img"
        subprocess.run(["zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", img], check=True)
        img.chmod(0o444)
        before = sha(img)
        hard = root / "hard"
        os.link(img, hard)
        (root / "sym").symlink_to(img)

        def check(code, *args, error=None):
            proc = subprocess.run([binary or "necrofs-not-implemented", "inspect", *args], capture_output=True)
            assert proc.returncode == code, (args, proc.returncode, proc.stderr)
            if error:
                assert error in proc.stderr, (args, proc.stderr)
            return proc.stdout

        try:
            for flag in ("--target", "--catalog", "--log", "--plugin-work-dir"):
                for alias in (img, hard, root / "sym"):
                    check(20, "--source", img, flag, alias)
            for suffix in ("-wal", "-shm", "-journal"):
                alias = root / ("catalog" + suffix)
                os.link(img, alias)
                check(20, "--source", img, "--catalog", root / "catalog")
                alias.unlink()
            safe = root / "new" / "target"
            report = json.loads(check(0, "--source", img, "--target", safe, "--json"))
            assert report["source_kind"] == "ImageFile" and not report["mounted_rw"]
            assert not safe.parent.exists()
            (root / "directory").mkdir()
            check(0, "--source", img, "--target", root / "directory/../safe-target")
            dangling = root / "unresolved"
            dangling.symlink_to("missing")
            check(20, "--source", img, "--target", str(dangling) + "/", error=b"unsafe output")
            check(20, "--source", img, "--target", root / "missing/../new", error=b"unsafe output")
            for sample, reason in [(bytes(12), b"read beyond source length"),
                                   (bytes(2048), b"missing Ext signature")]:
                invalid = root / "invalid"
                invalid.write_bytes(sample)
                check(1, "--source", invalid, error=reason)
        finally:
            assert before == sha(img)
    print("Image aliases and catalog companions refused (20); image unchanged.")


if __name__ == "__main__":
    main(sys.argv[1])
