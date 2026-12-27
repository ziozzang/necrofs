"""Compare displayed basenames only after independently hashing exported bytes."""

import argparse
import hashlib
import json
import re
import sqlite3
import struct
import subprocess
import tempfile
from pathlib import Path

from fixed_images import FIX, ROOT, run, sha


def copy_image(compressed, image):
    run("zstd", "-qd", compressed, "-o", image)
    image.chmod(0o600)


def debug(image, commands):
    result = subprocess.run(
        ["debugfs", "-w", "-f", "-", image],
        text=True,
        input="\n".join(commands) + "\n",
        capture_output=True,
        check=True,
    )
    assert len(result.stderr.splitlines()) == 1, result.stderr
    return result.stdout


def scripts(root, image, scenario):
    tree = scenario == "tree"
    copy_image(FIX / "F1/before.img.zst", image)
    dirs = ["/batch"] if not tree else ["/batch", "/batch/alpha", "/batch/beta"]
    if scenario == "series":
        dirs = ["/series", "/other"]
    setup = [f"mkdir {folder}" for folder in dirs]
    if scenario == "series":
        control = root / "live"
        control.write_text("print('surviving sibling')\n")
        setup.extend(f"write {control} /series/sample_{n}.py" for n in (100, 101))
    remove = []
    expected = {}
    for i in range(36 if tree else 48):
        directory = dirs[i % len(dirs)]
        basename = f"sample_{i:03}.py"
        path = f"{directory}/{basename}"
        header = ""
        if tree and i == 0:
            header = "# File: unrelated.py\n"
        elif scenario == "batch":
            if i % 3 == 0:
                header = f"# File: {basename}\n"
            elif i % 3 == 1:
                header = f"# Module: experiments.{basename[:-3]}\n"
            elif i == 2:
                header = "# File: obsolete.py\n"
            elif i % 2:
                header = "# File: east.py\n# File: west.py\n"
        data = (f"#!/usr/bin/env python3\n{header}print({i})\n").encode()
        local = root / basename
        local.write_bytes(data)
        setup += [f"write {local} {path}", f"dump {path} {local}.readback"]
        expected[path] = hashlib.sha256(data).hexdigest()
        remove.append(f"rm {path}")
    debug(image, setup)
    for path, digest in expected.items():
        assert sha(root / (Path(path).name + ".readback")) == digest
    # Reverse removal nests prior records inside a later rec_len merge.
    if tree:
        # Keep bytes intact but take away the two inode links used by the name join.
        slots = [
            re.search(r"Inode:\s+(\d+)", run("debugfs", "-R", f"stat {p}", image))[1]
            for p in list(expected)[-2:]
        ]
    debug(
        image,
        list(reversed(remove))
        + ([f"rmdir {d}" for d in reversed(dirs)] if tree else []),
    )
    if tree:
        debug(image, [f"seti <{slots[0]}>", f"set_inode_field <{slots[1]}> size 99"])
    return expected


def journal_slack(image):
    # F3 has no journal tag checksum. Merge one real entry with its predecessor
    # in the directory's journal copies, keeping the entry's bytes in their slack.
    copy_image(FIX / "F3/deleted.img.zst", image)
    expected = json.loads((FIX / "F3/expected.json").read_text())["files"]
    name = b"analyze.py"
    bs = 4096
    changed = 0
    with image.open("r+b") as stream:
        # Enumerate only journal data blocks, from the independent ext tool.
        layout = run("debugfs", "-R", "blocks <8>", image)
        for block in map(int, layout.split()):
            stream.seek(block * bs)
            buf = bytearray(stream.read(bs))
            if name not in buf:
                continue
            at, previous = 0, None
            while at + 8 <= bs:
                span, n = struct.unpack_from("<HB", buf, at + 4)
                if span < 8 + n or span % 4 or at + span > bs:
                    break
                if buf[at + 8 : at + 8 + n] == name:
                    assert previous is not None
                    struct.pack_into("<H", buf, previous + 4, at + span - previous)
                    stream.seek(block * bs)
                    stream.write(buf)
                    changed += 1
                    break
                previous, at = at, at + span
    assert changed
    return {f["path"]: f["sha256"] for f in expected}


def measure(binary, image, expected, root, scenario, improved):
    root.mkdir()
    out = root / "dump"
    before = sha(image)
    args = ["--source", image, "--catalog", root / "catalog"]
    all_rows = json.loads(run(binary, "dump", *args, "--target", out, "--json"))["files"]
    assert before == sha(image)
    correct = verified = estimated = wrong_guess = fallback = 0
    hits = {}
    rows = []
    for row in all_rows:
        digest = sha(out / row["output"])
        assert digest == row["content_sha256"]
        if row["kind"] == "LIVE":
            assert row["engine"] == "live" and row["status"] in ("LIVE", "PARTIAL")
            assert row["ok"] == (row["status"] == "LIVE")
            assert row["name_status"] == "verified"
            continue
        rows.append(row)
        if row["ok"]:
            assert expected.get(row["path"]) == digest, row
            if improved:
                assert row["name_status"] == "verified"
        if digest in expected.values():
            assert digest not in hits
            hits[digest] = row
    for path, digest in expected.items():
        row = hits[digest]
        exact = row["name"] == Path(path).name
        correct += exact
        if improved:
            status = row["name_status"]
            verified += status == "verified" and exact
            estimated += status == "estimated" and exact
            wrong_guess += status == "estimated" and not exact
            fallback += status == "fallback"
            if status == "estimated":
                assert not row["ok"] and any(
                    h["name"] == row["name"] and h["tier"] < 7 and 0 < h["weight"] < 1
                    for h in row["name_hypotheses"]
                )
            if scenario == "kernel":
                assert status == "verified" and row["ok"] and exact
            if scenario == "journal" and path.endswith("/analyze.py"):
                assert status == "fallback" and not row["ok"] and not exact
                assert not any(h["tier"] == 3 for h in row["name_hypotheses"])
            if scenario == "batch" and path.endswith("/sample_002.py"):
                assert status == "estimated" and row["name"] == "obsolete.py"
            elif scenario in ("batch", "tree", "series") and not exact:
                assert status == "fallback"
    wanted = {"batch": 32, "tree": 0, "series": 0, "journal": 8, "kernel": 9}
    if improved:
        if scenario == "S3":
            # Measure future basename improvements without prescribing zero recall.
            assert not verified and all(not row["ok"] for row in rows)
        else:
            assert correct == wanted[scenario], (scenario, correct, wanted)
        assert wrong_guess == int(scenario == "batch")
        if scenario == "journal":
            # A pre-fix stage 8 catalog for the same source must be recomputed.
            with sqlite3.connect(root / "catalog") as db:
                db.execute("UPDATE source SET schema_version=11")
                db.execute("DELETE FROM candidates")
            refreshed = json.loads(run(binary, "filter", *args, "--json"))["files"]
            assert any(
                r["content_sha256"] == expected["/study/analyze.py"]
                and r["name_status"] == "fallback"
                for r in refreshed
            )
            assert sha(image) == before
    print(
        f"{scenario} {'stage8' if improved else 'baseline'}: content={len(hits)}/{len(expected)} "
        f"basenames={correct}/{len(expected)} false_ok=0"
        + (
            f" verified_exact={verified} estimated_exact={estimated} estimated_wrong={wrong_guess} fallback={fallback}"
            if improved
            else ""
        ),
        flush=True,
    )


def reused_and_colliding(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        image = root / "source.img"
        copy_image(FIX / "F1/before.img.zst", image)
        local = root / "data"
        local.write_text("print(0)\n")
        debug(
            image,
            [
                "mkdir /series",
                "mkdir /secret",
                "mkdir /removed",
                f"write {local} /series/item100.py",
                f"write {local} /series/item101.py",
            ],
        )

        def inode(path):
            return re.search(
                r"Inode:\s+(\d+)", run("debugfs", "-R", f"stat {path}", image)
            )[1]

        def write(path, header, marker):
            data = f"#!/usr/bin/env python3\n{header}print({marker})\n".encode()
            local.write_bytes(data)
            debug(image, [f"write {local} {path}"])
            return hashlib.sha256(data).hexdigest()

        # Reallocate the same inode in another directory, then delete it again.
        supported = write("/series/item002.py", "# filename: item002.py\n", 5)
        write("/series/item001.py", "", 1)
        slot = inode("/series/item001.py")
        debug(
            image,
            [
                "set_inode_field /series/item001.py generation 11",
                "rm /series/item001.py",
            ],
        )
        reused = write("/secret/real.py", "# File: real.py\n", 2)
        assert inode("/secret/real.py") == slot
        debug(image, ["set_inode_field /secret/real.py generation 22"])
        # Keep the reused inode occupied while preparing independent samples.
        same = [write(f"/secret/alias{i}", "# filename: same.py\n", i) for i in (3, 4)]
        newer = write("/removed/stale.py", "# File: later.py\n", 6)
        child = inode("/removed/stale.py")
        parent = inode("/removed")
        modified = write("/removed/old.py", "# File: modified.py\n", 8)
        modified_slot = inode("/removed/old.py")
        other_format = write("/removed/mistaken.R", "# File: script.py\n", 7)
        debug(
            image,
            [
                "rm /removed/mistaken.R",
                "rm /removed/old.py",
                "rm /removed/stale.py",
                "rmdir /removed",
                f"set_inode_field <{parent}> dtime @2000000000",
                f"set_inode_field <{child}> dtime @2000000001",
                f"set_inode_field <{modified_slot}> ctime @2000000001",
                "rm /series/item002.py",
                "rm /secret/alias4",
                "rm /secret/alias3",
                "rm /secret/real.py",
            ],
        )
        image.chmod(0o444)
        before = sha(image)
        out = root / "out"
        rows = json.loads(
            run(
                binary,
                "dump",
                "--source",
                image,
                "--catalog",
                root / "catalog",
                "--target",
                out,
                "--json",
            )
        )["files"]
        hits = {sha(out / r["output"]): r for r in rows if r["kind"] != "LIVE"}
        assert hits[reused]["name_status"] == "fallback", hits[reused]
        assert {h["name"] for h in hits[reused]["name_hypotheses"]} >= {
            "item001.py",
            "real.py",
        }
        for digest, name in [
            (newer, "later.py"),
            (other_format, "script.py"),
            (modified, "modified.py"),
            (supported, "item002.py"),
            *((digest, "same.py") for digest in same),
        ]:
            row = hits[digest]
            assert (
                row["name"] == name
                and row["name_status"] == "estimated"
                and not row["ok"]
            ), row
            assert re.fullmatch(r"/recovered/block-\d+/" + re.escape(name), row["path"])
        assert hits[same[0]]["output"] != hits[same[1]]["output"]
        assert sum(h["tier"] == 6 for h in hits[same[0]]["name_hypotheses"]) == 1
        assert hits[supported]["name_hypotheses"][0]["tier"] == 3
        assert before == sha(image)


def main(binary, baseline):
    reused_and_colliding(binary)
    for scenario in ("kernel", "S3", "batch", "tree", "series", "journal"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "image"
            if scenario == "S3":
                copy_image(ROOT / "tests/fixtures/stage5/S3/deleted.img.zst", image)
                gold = json.loads((FIX / "F1/expected.json").read_text())["files"]
                expected = {
                    f["path"]: f["sha256"]
                    for f in gold
                    if Path(f["path"]).suffix in (".py", ".R", ".m", ".sh")
                }
            elif scenario == "kernel":
                # make_fixtures.sh used Linux rm after recording the independent oracle.
                gold = json.loads((FIX / "F1/expected.json").read_text())
                copy_image(FIX / "F1/deleted.img.zst", image)
                assert sha(image) == gold["images"]["deleted"]
                for f in gold["files"]:
                    stat = run("debugfs", "-R", f"stat <{f['inode']}>", image)
                    assert re.search(r"\bSize:\s+0\b", stat) and "dtime:" in stat, stat
                    assert not run(
                        "debugfs", "-R", f"blocks <{f['inode']}>", image
                    ).strip()
                expected = {f["path"]: f["sha256"] for f in gold["files"]}
            elif scenario == "journal":
                expected = journal_slack(image)
            else:
                expected = scripts(root, image, scenario)
            image.chmod(0o444)
            if baseline:
                measure(baseline, image, expected, root / "baseline", scenario, False)
            measure(binary, image, expected, root / "stage8", scenario, True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--baseline")
    args = parser.parse_args()
    main(args.binary, args.baseline)
