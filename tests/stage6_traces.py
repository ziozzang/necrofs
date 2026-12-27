"""Independent zlib/Git oracle and cross-file name evidence on an unmounted image."""

import hashlib
import json
import py_compile
import random
import sqlite3
from pathlib import Path
import sys
import tempfile
import zlib
from fixed_images import ROOT, run, sha


def main(binary):
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        tmp = Path(tmp)
        image = tmp / "volume"
        with image.open("wb") as f:
            f.truncate(16 << 20)
        run("mkfs.ext4", "-q", "-F", "-b", "4096", image)
        payload = b"def physics():\n    return 17\n"
        obj = b"blob " + str(len(payload)).encode() + bytes(1) + payload
        writes = {
            "blob": zlib.compress(obj),
            "script": payload,
            "driver": b"#!/bin/sh\npython3 physics.py\n",
            "swap": b"b0VIM 9.0" + bytes(4096 - 9),
        }
        large = random.Random(347).randbytes(9531)
        large_obj = b"blob 9531\0" + large
        writes.update(
            large=zlib.compress(large_obj),
            bad=zlib.compress(b"blob 3\0xx"),
            truncated=zlib.compress(b"blob 5\0abcde")[:-1],
            empty=zlib.compress(b"blob 0\0"),
        )
        matlab = b"function result = declared()\nresult = 2;\nend\n"
        writes["matlab"] = matlab
        (tmp / "physics.py").write_bytes(payload)
        py_compile.compile(
            str(tmp / "physics.py"), cfile=str(tmp / "physics.pyc"), doraise=True
        )
        writes["cache"] = (tmp / "physics.pyc").read_bytes()
        live = {
            "consumer.py": b"import numpy as np\nx = np.load('measurement.npy')\nnp.save('result.npy', x)\n",
            "physics.pyc": (tmp / "physics.pyc").read_bytes(),
            "autosaved.asv": matlab,
            ".bash_history": b"python3 physics.py\npython3 another.py\n",
        }
        for name, content in (writes | live).items():
            p = tmp / name
            p.write_bytes(content)
            run("debugfs", "-w", "-R", f"write {p} /{name}", image)
        for name in writes:
            run("debugfs", "-w", "-R", f"rm /{name}", image)
        image.chmod(0o444)
        before = sha(image)
        args = ["--source", image, "--catalog", tmp / "catalog"]
        run(binary, "scan", *args)
        out = tmp / "out"
        all_rows = json.loads(run(binary, "dump", *args, "--target", out, "--json"))[
            "files"
        ]
        for r in all_rows:
            if r["kind"] == "LIVE":
                assert r["engine"] == "live" and r["status"] in ("LIVE", "PARTIAL")
                assert r["ok"] == (r["status"] == "LIVE")
        rows = [r for r in all_rows if r["kind"] != "LIVE"]
        assert before == sha(image) and all(not r["ok"] for r in rows)
        copies = [r for r in rows if (out / r["output"]).read_bytes() == payload]
        assert len(copies) == 2
        git = next(r for r in copies if r["engine"] == "auxiliary")
        assert git["git_oid"] == hashlib.sha1(obj).hexdigest()
        blobs = [r for r in rows if r.get("git_oid")]
        assert {r["git_oid"] for r in blobs} == {
            hashlib.sha1(data).hexdigest() for data in (obj, large_obj, b"blob 0\0")
        }
        assert any((out / r["output"]).read_bytes() == large for r in blobs)
        assert {r["duplicate_group"] for r in copies} == {
            hashlib.sha256(payload).hexdigest()
        }
        mat = next(r for r in rows if (out / r["output"]).read_bytes() == matlab)
        assert mat["name"] == "autosaved.m" and mat["name_hypotheses"][0]["tier"] == 4
        source = next(r for r in copies if r["engine"] == "carve")
        assert source["name"] == "physics.py"
        assert {4, 5, 6, 7} <= {h["tier"] for h in source["name_hypotheses"]}
        assert {h["source"] for h in source["name_hypotheses"] if h["tier"] == 4} >= {
            "/physics.pyc",
            "/.bash_history",
        }
        assert any(
            h["source"].startswith("bytecode at block")
            for h in source["name_hypotheses"]
        )
        with sqlite3.connect(tmp / "catalog") as db:
            assert set(
                db.execute(
                    "SELECT operation,target_name FROM io_edges WHERE source='/consumer.py'"
                )
            ) == {("read", "measurement.npy"), ("write", "result.npy")}
            assert (
                db.execute(
                    "SELECT count(*) FROM io_edges WHERE operation='invoke' AND target_name='physics.py'"
                ).fetchone()[0]
                >= 2
            )
        assert any(
            r["name"].endswith(".swp") and r["engine"] == "auxiliary" for r in rows
        )
        print("Git payload and object ID, Vim header, I/O edge and declaration match")


if __name__ == "__main__":
    main(sys.argv[1])
