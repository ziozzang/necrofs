"""Independently alter disposable home blocks, then check confidence and safe retries."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from fixed_images import FIX, ROOT, run, sha


def main(binary):
    folder=FIX/"F1"
    gold=json.loads((folder/"expected.json").read_text())
    files={Path(f["path"]).name:f for f in gold["files"]}
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
        tmp=Path(tmp)
        image=tmp/"damage.img"
        subprocess.run(["zstd","-qd",folder/"deleted.img.zst","-o",image],check=True)
        bs=4096
        with image.open("r+b") as stream:
            # The single F1 group descriptor starts at block 1.
            stream.seek(bs)
            bitmap,=struct.unpack("<I",stream.read(4))
            f=files["analyze.py"]
            tail=f["runs"][0]["physical"]+1
            stream.seek(bitmap*bs+tail//8)
            bit=stream.read(1)[0]
            assert not bit & (1<<(tail%8))
            stream.seek(-1,1)
            stream.write(bytes([bit|(1<<(tail%8))]))
            stream.seek(tail*bs)
            stream.write(b"replacement")
            for r in files["small.npy"]["runs"]:
                stream.seek(r["physical"]*bs)
                stream.write(bytes(r["length"]*bs))
            stream.seek(files["large.npy"]["runs"][0]["physical"]*bs)
            stream.write(b"broken")
        image.chmod(0o444)
        digest=sha(image)
        db=tmp/"catalog"
        target=tmp/"dump"
        try:
            args=["--source",image,"--catalog",db]
            run(binary,"dump",*args,"--target",target)
            rows={r["name"]:r for r in json.loads((target/"manifest.json").read_text())["files"]}
            for name,status in [("analyze.py","PARTIAL"),("small.npy","TRIMMED_SUSPECT"),("large.npy","UNVERIFIED")]:
                r=rows[name]
                assert r["status"]==status and not r["ok"] and r["output"].startswith("files_partial/")
                assert sha(target/r["output"]) != files[name]["sha256"]
            assert rows["analyze.py"]["damaged_ranges"]==[[bs,f["size"]]]
            run(binary,"dump",*args,"--path-prefix","/study/plot","--uid",str(rows["plot.R"]["uid"]),
                "--no-preserve-tree","--no-verify-hash","--deleted-after","2000-01-01","--target",tmp/"subset")
            selected,=json.loads((tmp/"subset/manifest.json").read_text())["files"]
            assert not selected["ok"] and selected["output"]=="files/plot.R"
            assert json.loads(run(binary,"scan",*args,"--deleted-before","2000-01-01","--json"))["candidates"]==0
            alias=subprocess.run([binary,"scan","--source",image,"--catalog",image],capture_output=True)
            assert alias.returncode==20
            other=tmp/"other.img"
            subprocess.run(["zstd","-qd",folder/"deleted.img.zst","-o",other],check=True)
            other.chmod(0o444)
            mismatch=subprocess.run([binary,"dump","--source",other,"--catalog",db,"--target",tmp/"wrong"],capture_output=True)
            assert mismatch.returncode and b"different source" in mismatch.stderr and not (tmp/"wrong").exists()
            assert sha(other)==gold["images"]["deleted"]
            print("Damaged, zeroed and wrong-header files: zero ok; EOF damage range, filters, catalog mismatch and source alias checked.")
        finally:
            assert sha(image)==digest


if __name__=="__main__":
    main(sys.argv[1])
