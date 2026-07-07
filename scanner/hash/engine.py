import asyncio
import hashlib
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class HashResult:
    """All computed hashes for a file."""
    md5: str
    sha1: str
    sha256: str
    sha512: str
    blake2b: str


_CACHE: OrderedDict[str, HashResult] = OrderedDict()
_CACHE_MAX = 5000


async def compute_hashes(path: Path) -> HashResult:
    """Compute all hashes for a file asynchronously."""
    return await asyncio.to_thread(_compute_hashes_sync, path)


def _compute_hashes_sync(path: Path) -> HashResult:
    """Compute all hashes for a file synchronously in a single streaming pass."""
    # Check cache by path+mtime
    try:
        stat = path.stat()
        cache_key = f"{path}:{stat.st_mtime}:{stat.st_size}"
        if cache_key in _CACHE:
            _CACHE.move_to_end(cache_key)
            return _CACHE[cache_key]
    except Exception:
        cache_key = None

    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    h_sha512 = hashlib.sha512()
    h_blake2b = hashlib.blake2b()

    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
            h_sha512.update(chunk)
            h_blake2b.update(chunk)

    result = HashResult(
        md5=h_md5.hexdigest(),
        sha1=h_sha1.hexdigest(),
        sha256=h_sha256.hexdigest(),
        sha512=h_sha512.hexdigest(),
        blake2b=h_blake2b.hexdigest(),
    )

    if cache_key:
        _CACHE[cache_key] = result
        if len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)

    return result


def hash_string(value: str) -> str:
    """Hash an arbitrary string using SHA256."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def clear_cache() -> None:
    """Clear the hash cache."""
    _CACHE.clear()
