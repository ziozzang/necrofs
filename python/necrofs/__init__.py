"""Python bindings for necrofs: read-only, mount-free filesystem forensics and recovery.

The functions call the necrofs C library (``necrofs-ffi``) through :mod:`ctypes` and
return plain ``dict`` objects decoded from its JSON results. Failures raise
:class:`NecrofsError` with a stable ``code`` (for example ``"USAGE"``, ``"IO_ERROR"``,
``"LIVE_SOURCE"``) and a human-readable ``message``.

The shared library is found, in order, at:

1. ``$NECROFS_LIB``: a path to the library file itself, or to a folder holding it;
2. this package's folder (``libnecrofs_ffi.so``, ``libnecrofs_ffi.dylib`` or
   ``necrofs_ffi.dll`` copied next to ``__init__.py``).

Build it with ``cargo build --release -p necrofs-ffi``; the file appears in
``target/release/``.

Every operation is read-only on the source. :func:`extract` writes recovered files to a
separate destination folder only, and refuses a destination on the source itself.

Example::

    import necrofs
    print(necrofs.probe("disk.img")["regions"])
    report = necrofs.scan("disk.img", partition=1, filters=["kind:deleted"])
    for entry in report["entries"]:
        print(entry["path"], entry["size"], entry["status"])
    necrofs.extract("disk.img", "/mnt/other-disk/recovered", partition=1, only=["*.pdf"])
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

__all__ = [
    "NecrofsError",
    "abi_version",
    "check",
    "extract",
    "hash_file",
    "library_path",
    "probe",
    "scan",
    "smart_decode",
    "version",
]

__version__ = "1.0.0"

#: Version of the C contract these bindings were written for.
ABI_VERSION = 1

PathLike = Union[str, "os.PathLike[str]"]


class NecrofsError(Exception):
    """A necrofs call failed. ``code`` is stable and machine-readable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _library_names() -> List[str]:
    if sys.platform == "win32":
        return ["necrofs_ffi.dll"]
    if sys.platform == "darwin":
        return ["libnecrofs_ffi.dylib"]
    return ["libnecrofs_ffi.so"]


def library_path() -> Path:
    """Where the shared library will be loaded from. Raises NecrofsError if it is missing."""
    candidates: List[Path] = []
    env = os.environ.get("NECROFS_LIB")
    if env:
        given = Path(env)
        if given.is_dir():
            candidates.extend(given / name for name in _library_names())
        else:
            candidates.append(given)
    else:
        here = Path(__file__).resolve().parent
        candidates.extend(here / name for name in _library_names())
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    looked = ", ".join(str(c) for c in candidates)
    raise NecrofsError(
        "LIBRARY_NOT_FOUND",
        f"the necrofs shared library was not found (looked at: {looked}). Build it with "
        "`cargo build --release -p necrofs-ffi` and set NECROFS_LIB to the file or its folder, "
        "or copy it into the necrofs package folder.",
    )


_lib: Optional[ctypes.CDLL] = None
_lib_lock = threading.Lock()


def _load() -> ctypes.CDLL:
    global _lib
    if _lib is not None:
        return _lib
    with _lib_lock:
        if _lib is not None:
            return _lib
        path = library_path()
        try:
            lib = ctypes.CDLL(str(path))
        except OSError as exc:
            raise NecrofsError("LIBRARY_NOT_FOUND", f"could not load {path}: {exc}") from exc
        c_str = ctypes.c_char_p
        owned = ctypes.c_void_p  # kept as a raw pointer so it can be freed
        lib.necrofs_version.argtypes = []
        lib.necrofs_version.restype = c_str
        lib.necrofs_abi_version.argtypes = []
        lib.necrofs_abi_version.restype = ctypes.c_uint32
        lib.necrofs_probe.argtypes = [c_str]
        lib.necrofs_probe.restype = owned
        for name in ("necrofs_scan", "necrofs_extract", "necrofs_check"):
            func = getattr(lib, name)
            func.argtypes = [c_str, c_str]
            func.restype = owned
        lib.necrofs_smart_decode.argtypes = [
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_size_t,
            c_str,
        ]
        lib.necrofs_smart_decode.restype = owned
        lib.necrofs_hash_file.argtypes = [c_str]
        lib.necrofs_hash_file.restype = owned
        lib.necrofs_last_error.argtypes = []
        lib.necrofs_last_error.restype = c_str
        lib.necrofs_string_free.argtypes = [ctypes.c_void_p]
        lib.necrofs_string_free.restype = None
        found = lib.necrofs_abi_version()
        if found != ABI_VERSION:
            raise NecrofsError(
                "ABI_MISMATCH",
                f"{path} implements C contract {found}, these bindings need {ABI_VERSION}",
            )
        _lib = lib
        return lib


def _text(value: Union[str, "os.PathLike[str]"], name: str) -> bytes:
    text = os.fspath(value)
    if isinstance(text, bytes):
        text = os.fsdecode(text)
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise NecrofsError("USAGE", f"{name} is not valid UTF-8: {exc}") from exc


def _result(lib: ctypes.CDLL, ptr: Optional[int]) -> Dict[str, Any]:
    if not ptr:
        raw = lib.necrofs_last_error()
        if raw is None:
            raise NecrofsError("INTERNAL", "call failed without an error description")
        err = json.loads(raw.decode("utf-8"))
        raise NecrofsError(err.get("code", "INTERNAL"), err.get("message", ""))
    try:
        text = ctypes.string_at(ptr).decode("utf-8")
    finally:
        lib.necrofs_string_free(ptr)
    return json.loads(text)


def _options(**values: Any) -> bytes:
    present = {k: v for k, v in values.items() if v is not None}
    return json.dumps(present).encode("utf-8")


def _list(values: Optional[Iterable[str]], name: str) -> Optional[List[str]]:
    if values is None:
        return None
    if isinstance(values, (str, bytes)):
        raise NecrofsError("USAGE", f"{name} must be a list of strings, not a single string")
    return [str(v) for v in values]


def _path(value: Optional[PathLike]) -> Optional[str]:
    return None if value is None else os.fspath(value)


def version() -> str:
    """Version of the loaded necrofs library, for example ``"1.0.0"``."""
    return _load().necrofs_version().decode("utf-8")


def abi_version() -> int:
    """Version of the C contract implemented by the loaded library."""
    return int(_load().necrofs_abi_version())


def probe(source: PathLike) -> Dict[str, Any]:
    """Partition table and filesystems of a disk, partition or image (read-only).

    Returns ``{"size", "sector_size", "container", "table", "regions", "notes"}``.
    """
    lib = _load()
    return _result(lib, lib.necrofs_probe(_text(source, "source")))


def scan(
    source: PathLike,
    *,
    partition: Optional[int] = None,
    offset: Optional[int] = None,
    length: Optional[int] = None,
    only: Optional[Iterable[str]] = None,
    filters: Optional[Iterable[str]] = None,
    quick: bool = False,
    include_live: bool = True,
    include_deleted: bool = True,
    max_entries: Optional[int] = None,
    catalog: Optional[PathLike] = None,
) -> Dict[str, Any]:
    """Scan for live and deleted files (read-only).

    ``only`` lists paths, file names or globs for a fast targeted scan. ``filters`` uses the
    ``necrofs filter --filter`` grammar, all must match: ``"kind:deleted"``,
    ``"size>=1024"``, ``"ext:pdf,docx"``, ``"mime:image/*"``, ``"path-prefix:/home"``,
    ``"deleted>=2024-01-01"``. ``quick`` runs the quick scan instead of the full one.
    ``catalog`` keeps the full scan's SQLite catalog at that path for reuse.

    Returns ``{"filesystem", "source_size", "entries", "warnings", "partial"}``.
    """
    lib = _load()
    opts = _options(
        partition=partition,
        offset=offset,
        length=length,
        only=_list(only, "only"),
        filters=_list(filters, "filters"),
        mode="quick" if quick else "full",
        include_live=include_live,
        include_deleted=include_deleted,
        max_entries=max_entries,
        catalog=_path(catalog),
    )
    return _result(lib, lib.necrofs_scan(_text(source, "source"), opts))


def extract(
    source: PathLike,
    target: PathLike,
    *,
    partition: Optional[int] = None,
    offset: Optional[int] = None,
    length: Optional[int] = None,
    only: Optional[Iterable[str]] = None,
    filters: Optional[Iterable[str]] = None,
    include_live: bool = True,
    include_deleted: bool = True,
    preserve_paths: bool = True,
    overwrite: bool = False,
    verify: bool = True,
) -> Dict[str, Any]:
    """Recover matching files into ``target``, a folder on storage other than the source.

    With ``verify`` (the default) every written file is read back and its SHA-256 compared
    with the bytes read from the source and with the scan's hash; mismatches are counted in
    ``verify_failures`` and listed in ``warnings``.

    Returns ``{"filesystem", "extracted", "skipped", "bytes_written", "warnings", "files",
    "verify_failures"}``; each of ``files`` has ``path``, ``output``, ``bytes``,
    ``deleted``, ``sha256``, ``expected_sha256`` and ``verified``.
    """
    lib = _load()
    opts = _options(
        target=os.fspath(target),
        partition=partition,
        offset=offset,
        length=length,
        only=_list(only, "only"),
        filters=_list(filters, "filters"),
        include_live=include_live,
        include_deleted=include_deleted,
        preserve_paths=preserve_paths,
        overwrite=overwrite,
        verify=verify,
    )
    return _result(lib, lib.necrofs_extract(_text(source, "source"), opts))


def check(
    source: PathLike,
    *,
    partition: Optional[int] = None,
    offset: Optional[int] = None,
    length: Optional[int] = None,
) -> Dict[str, Any]:
    """Partition-table or filesystem integrity check, strictly read-only.

    Without a partition or offset the whole source is checked (its partition table first).
    Returns ``{"filesystem", "ok", "repair_supported", "issues", "warnings"}``.
    """
    lib = _load()
    opts = _options(partition=partition, offset=offset, length=length)
    return _result(lib, lib.necrofs_check(_text(source, "source"), opts))


def smart_decode(data: bytes, kind: str = "nvme") -> Dict[str, Any]:
    """Decode raw S.M.A.R.T. pages captured from a drive.

    ``kind="nvme"``: the 512-byte SMART / Health log page, optionally followed by the
    4096-byte Identify Controller page. ``kind="ata"``: 512 bytes of SMART data, optionally
    followed by 512 bytes of thresholds and 512 bytes of IDENTIFY DEVICE.
    """
    lib = _load()
    raw = bytes(data)
    buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw) if raw else None
    ptr = lib.necrofs_smart_decode(buf, len(raw), _text(kind, "kind"))
    return _result(lib, ptr)


def hash_file(path: PathLike) -> Dict[str, Any]:
    """SHA-256, SHA-1, MD5, entropy and MIME type of a file, in one read-only pass."""
    lib = _load()
    return _result(lib, lib.necrofs_hash_file(_text(path, "path")))
