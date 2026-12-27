# necrofs for Python

Read-only, mount-free filesystem forensics and file recovery from Python. These are
`ctypes` bindings to the necrofs C library (`necrofs-ffi`); they need no compiler and no
third-party Python package.

```sh
cargo build --release -p necrofs-ffi          # builds target/release/libnecrofs_ffi.so
export NECROFS_LIB=$PWD/target/release/libnecrofs_ffi.so
export PYTHONPATH=$PWD/python
```

```python
import necrofs

disk = necrofs.probe("disk.img")                     # partition table and filesystems
report = necrofs.scan("disk.img", partition=1)        # live and deleted files
deleted = necrofs.scan("disk.img", partition=1, filters=["kind:deleted", "ext:pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0                 # every file read back and SHA-256 checked
health = necrofs.check("disk.img", partition=1)
digest = necrofs.hash_file("/mnt/other/recovered/report.pdf")
```

Every function returns a `dict` and raises `necrofs.NecrofsError` (with `.code` and
`.message`) on failure. Nothing is ever written to the source; `extract` refuses a
destination on the source itself.

The library is looked up at `$NECROFS_LIB` (a file or a folder) and then next to
`necrofs/__init__.py`. To build a wheel, copy the built library into `python/necrofs/`
and run `python3 -m pip wheel python/`.

Tests: `cargo test -p necrofs-ffi --test python` builds the library, writes synthetic
FAT32 and Ext4 images and runs `python/tests` with pytest (or unittest).
