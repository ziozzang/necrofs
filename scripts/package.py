#!/usr/bin/env python3
"""Pack one built executable for download.

    python3 scripts/package.py <target triple> <output folder>

Takes target/<triple>/release/necrofs, adds the license, the notices of the libraries it
contains, the readme files and the change log, and writes one archive: .zip for Windows,
.tar.gz elsewhere. Prints the archive path.
"""
import io
import os
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile
from pathlib import Path

import third_party_licenses

HERE = Path(__file__).resolve().parent.parent
DOCUMENTS = ["LICENSE", "README.md", "README.ko.md", "CHANGELOG.md"]


def main(target, output):
    windows = "windows" in target
    version = tomllib.loads((HERE / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    program = "necrofs.exe" if windows else "necrofs"
    built = Path(os.environ.get("CARGO_TARGET_DIR", HERE / "target")) / target / "release" / program
    folder = f"necrofs-{version}-{target}"
    with tempfile.TemporaryDirectory() as tmp:
        notices = Path(tmp) / "THIRD-PARTY-LICENSES.txt"
        third_party_licenses.main(target, notices)
        files = [(program, built.read_bytes(), 0o755)]
        files += [(name, (HERE / name).read_bytes(), 0o644) for name in DOCUMENTS]
        files.append((notices.name, notices.read_bytes(), 0o644))
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{folder}{'.zip' if windows else '.tar.gz'}"
    if windows:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
            for name, data, _ in files:
                out.writestr(f"{folder}/{name}", data)
    else:
        with tarfile.open(archive, "w:gz") as out:
            for name, data, mode in files:
                entry = tarfile.TarInfo(f"{folder}/{name}")
                entry.size, entry.mode = len(data), mode
                entry.mtime = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
                out.addfile(entry, io.BytesIO(data))
    print(archive)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
