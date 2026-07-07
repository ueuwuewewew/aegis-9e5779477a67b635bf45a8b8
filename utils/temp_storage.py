import asyncio
import hashlib
import uuid
from pathlib import Path
from contextlib import asynccontextmanager
from typing import AsyncGenerator

import aiofiles

from utils.logging_setup import get_logger

logger = get_logger("temp_storage")


class TempStorage:
    def __init__(self, temp_dir: Path) -> None:
        self._dir = temp_dir
        self._dir.mkdir(parents=True, exist_ok=True)

    def _allocate_path(self, suffix: str = "") -> Path:
        return self._dir / f"{uuid.uuid4().hex}{suffix}"

    @asynccontextmanager
    async def temp_file(self, suffix: str = "") -> AsyncGenerator[Path, None]:
        path = self._allocate_path(suffix)
        try:
            yield path
        finally:
            await self._safe_delete(path)

    @asynccontextmanager
    async def temp_dir(self) -> AsyncGenerator[Path, None]:
        path = self._allocate_path()
        path.mkdir(parents=True, exist_ok=True)
        try:
            yield path
        finally:
            await self._safe_delete_tree(path)

    async def write_bytes(self, data: bytes, suffix: str = "") -> Path:
        path = self._allocate_path(suffix)
        async with aiofiles.open(path, "wb") as fh:
            await fh.write(data)
        return path

    async def _safe_delete(self, path: Path) -> None:
        try:
            if path.exists():
                path.unlink()
        except Exception as exc:
            logger.warning("Failed to delete temp file %s: %s", path, exc)

    async def _safe_delete_tree(self, path: Path) -> None:
        try:
            if path.exists() and path.is_dir():
                import shutil
                await asyncio.to_thread(shutil.rmtree, path, ignore_errors=True)
        except Exception as exc:
            logger.warning("Failed to delete temp dir %s: %s", path, exc)

    async def cleanup_stale(self, max_age_seconds: int = 3600) -> int:
        import time
        now = time.time()
        count = 0
        for entry in self._dir.iterdir():
            try:
                age = now - entry.stat().st_mtime
                if age > max_age_seconds:
                    if entry.is_file():
                        entry.unlink()
                    elif entry.is_dir():
                        import shutil
                        shutil.rmtree(entry, ignore_errors=True)
                    count += 1
            except Exception:
                pass
        return count
