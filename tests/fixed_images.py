"""Rootless L1/L2 gate. Always check immutability, including failing inspections."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

os.environ["LC_ALL"] = "C"
os.environ["PATH"] += ":/usr/sbin:/sbin"
ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures/images"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def inspect(binary, image):
    if not binary:
        raise AssertionError("inspect is not implemented")
    data = json.loads(run(binary, "inspect", "--source", image, "--json"))
    validate_clean_report(data, image, "ImageFile")


def validate_clean_report(data, image, kind):
    header = dict(line.split(":", 1) for line in run("dumpe2fs", "-h", image).splitlines() if ":" in line)
    blocks = int(header["Block count"])
    first = int(header["First block"])
    per = int(header["Blocks per group"])
    assert data["block_size"] == int(header["Block size"])
    assert data["block_count"] == blocks
    assert data["groups"] == (blocks - first + per - 1) // per
    assert data["descriptor_size"] == int(header.get("Group descriptor size", 32))
    assert data["first_data_block"] == first
    assert data["blocks_per_group"] == per
    assert data["inode_size"] == int(header["Inode size"])
    assert sorted(data["features"]) == sorted(header["Filesystem features"].split())
    assert data["source_kind"] == kind and data["mounted_rw"] is False
    assert data["bad_ranges"] == []
    if kind == "ImageFile":
        assert data["discard_supported"] is None
    assert data["warnings"] == (["DISCARD_SUPPORTED"] if data["discard_supported"] else [])


def main(binary):
    pending = []
    with tempfile.TemporaryDirectory(prefix=".gate-", dir=ROOT) as tmp:
        for variant in ("F1", "F2", "F3", "F4"):
            folder = FIX / variant
            oracle = json.loads((folder / "expected.json").read_text())
            assert oracle["variant"] == variant and oracle["scenario"] == "S1"
            assert len(oracle["files"]) == 9
            for name in ("before", "deleted"):
                image = Path(tmp) / f"{variant}-{name}.img"
                subprocess.run(["zstd", "-qd", folder / (name + ".img.zst"), "-o", image], check=True)
                image.chmod(0o444)
                before = sha(image)
                assert before == oracle["images"][name]
                try:
                    inspect(binary, image)
                except AssertionError as exc:
                    pending.append(f"{variant}/{name}: {exc}")
                finally:
                    assert sha(image) == before, f"{image} changed"
    assert not pending, "\n".join(pending)
    print("F1-F4: 8 read-only images unchanged; geometry and feature names match dumpe2fs.")


if __name__ == "__main__":
    main(sys.argv[1])
