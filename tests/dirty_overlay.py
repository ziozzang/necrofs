"""Restore old home bitmap bytes in a crash copy. Only committed replay can pass."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

from fixed_images import FIX, ROOT, sha, run


def main(binary):
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
        tmp=Path(tmp)
        image=tmp/"crash.img"
        before=tmp/"old.img"
        for src,dst in [(FIX.parent/"recovery/F1-S4/deleted.img.zst",image),
                        (FIX/"F1/before.img.zst",before)]:
            subprocess.run(["zstd","-qd",src,"-o",dst],check=True)
        with before.open("rb") as old, image.open("r+b") as new:
            old.seek(4096)
            block_map,inode_map=struct.unpack("<II",old.read(8))
            # Restore both pre-checkpoint bitmaps together with their descriptor checksums.
            for block in (1,block_map,inode_map):
                old.seek(block*4096)
                new.seek(block*4096)
                new.write(old.read(4096))
        image.chmod(0o444)
        gold=json.loads((FIX/"F1/expected.json").read_text())
        first=gold["files"][0]["runs"][0]["physical"]
        assert "marked in use" in run("debugfs","-R",f"testb {first}",image)
        digest=sha(image)
        try:
            args = ["--source", image, "--catalog", tmp/"catalog", "--json"]
            estimate = json.loads(run(binary, "scan", "--quick", *args))
            assert estimate["metadata_view"] == "before_replay" and estimate["replayed_blocks"] == 0
            assert estimate["suspected_damage_count"] == len(gold["files"])
            assert not (tmp/"catalog").exists()
            report=json.loads(run(binary,"scan","--source",image,"--catalog",tmp/"catalog","--json"))
            assert report["metadata_view"] == "after_replay"
            assert report["replayed_blocks"] and report["verified"]==len(gold["files"])
            print("Dirty home bitmap marks a deleted block in use; committed overlay verifies all nine files.")
        finally:
            assert sha(image)==digest


if __name__=="__main__":
    main(sys.argv[1])
