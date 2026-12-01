"""Create compressible scientific files and capture independent pre-deletion evidence."""
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import sys


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def create(root):
    import h5py
    import numpy as np
    from scipy.io import savemat

    root.mkdir()
    for name, line in {"analyze.py": "print(sum(range(10)))", "plot.R": "print(mean(1:8))",
                       "run.sh": "echo dataset", "signal.m": "disp(mean(1:8));"}.items():
        (root / name).write_text((line + "\n") * 320)
    small = np.arange(512, dtype="<i4")
    np.save(root / "small.npy", small)
    np.save(root / "large.npy", np.tile(small, 1024))
    for compressed in (False, True):
        savemat(root / ("compressed.mat" if compressed else "plain.mat"),
                {"signal": small}, do_compression=compressed)
    path = root / "userblock.mat"
    with h5py.File(path, "w", userblock_size=512) as dataset:
        array = dataset.create_dataset("signal", data=small.reshape(-1, 1))
        array.attrs["MATLAB_class"] = np.bytes_("int32")
    with path.open("r+b") as stream:
        stream.write(b"MATLAB 7.3 MAT-file, Platform: GLNXA64, HDF5 schema 1.00".ljust(116)
                     + bytes(8) + b"\x00\x02IM")


def debug(image, command):
    p = subprocess.run(["debugfs", "-R", command, image], text=True,
                       capture_output=True, check=True)
    if len(p.stderr.splitlines()) > 1:
        raise RuntimeError(p.stderr)
    return p.stdout


def record(root, image, out, variant):
    files = []
    for file in sorted(root.iterdir()):
        path = "/study/" + file.name
        stat = debug(image, "stat " + path)
        ino = int(re.search(r"Inode:\s+(\d+)", stat)[1])
        runs = []
        for lo, hi, start, end in re.findall(r"\((\d+)(?:-(\d+))?\):(\d+)(?:-(\d+))?", stat):
            length = int(hi or lo) - int(lo) + 1
            assert length == int(end or start) - int(start) + 1
            runs.append({"logical": int(lo), "physical": int(start), "length": length})
        assert runs
        dumped = image.parent / "reference"
        debug(image, f'dump {path} "{dumped}"')
        assert sha(dumped) == sha(file)
        files.append(dict(path=path, inode=ino, size=dumped.stat().st_size,
                          sha256=sha(dumped), runs=runs, debugfs_stat=stat))
    header = subprocess.check_output(["dumpe2fs", "-h", image], text=True)
    (out / "expected.json").write_text(json.dumps(dict(schema=1, variant=variant,
        scenario="S1", kernel=platform.release(), images={"before": sha(image)},
        dumpe2fs=header, files=files), indent=2) + "\n")


def finish(image, out):
    dest = out / "expected.json"
    data = json.loads(dest.read_text())
    listing = debug(image, "ls -p /study")
    for file in data["files"]:
        assert "/" + Path(file["path"]).name + "/" not in listing
    data["images"]["deleted"] = sha(image)
    dest.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    op, *args = sys.argv[1:]
    if op == "create":
        create(Path(args[0]))
    elif op == "record":
        record(*map(Path, args[:3]), args[3])
    elif op == "finish":
        finish(*map(Path, args))
    else:
        raise SystemExit("unknown operation")
