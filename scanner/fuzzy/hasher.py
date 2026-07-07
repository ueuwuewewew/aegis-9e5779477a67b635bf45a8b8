import asyncio
import hashlib
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.fuzzy")


async def compute_fuzzy_hash(path: Path) -> Optional[str]:
    return await asyncio.to_thread(_compute_ssdeep, path)


def _compute_ssdeep(path: Path) -> Optional[str]:
    try:
        import ssdeep
        return ssdeep.hash_from_file(str(path))
    except ImportError:
        pass
    try:
        return _tlsh_hash(path)
    except Exception:
        return None


def _tlsh_hash(path: Path) -> Optional[str]:
    try:
        import tlsh
        with open(path, "rb") as fh:
            data = fh.read()
        if len(data) < 50:
            return None
        return tlsh.hash(data)
    except ImportError:
        return None
    except Exception:
        return None


def compare_fuzzy_hashes(hash1: str, hash2: str) -> Optional[int]:
    try:
        import ssdeep
        return ssdeep.compare(hash1, hash2)
    except ImportError:
        pass
    try:
        import tlsh
        score = tlsh.diffxlen(hash1, hash2)
        similarity = max(0, 100 - score)
        return similarity
    except (ImportError, Exception):
        return None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def find_similar_in_db(fuzzy_hash: str, repository) -> list[dict]:
    if not fuzzy_hash:
        return []
    return await asyncio.to_thread(_find_similar_sync, fuzzy_hash, repository)


def _find_similar_sync(fuzzy_hash: str, repository) -> list[dict]:
    try:
        rows = repository._execute(
            "SELECT sha256, filename, fuzzy_hash FROM files WHERE fuzzy_hash IS NOT NULL LIMIT 1000"
        ).fetchall()
        similar = []
        for row in rows:
            stored = row["fuzzy_hash"]
            if not stored:
                continue
            score = compare_fuzzy_hashes(fuzzy_hash, stored)
            if score is not None and score >= 70:
                similar.append({
                    "sha256": row["sha256"],
                    "filename": row["filename"],
                    "similarity": score,
                })
        return sorted(similar, key=lambda x: x["similarity"], reverse=True)[:5]
    except Exception as exc:
        logger.debug("Fuzzy similarity search failed: %s", exc)
        return []
