import asyncio
import time
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.clamav")


async def scan_with_clamav(
    path: Path,
    host: str,
    port: int,
    enabled: bool,
) -> ModuleResult:
    if not enabled:
        return ModuleResult(
            module_name="clamav",
            risk_score=0,
            metadata={"status": "disabled"},
        )

    return await asyncio.to_thread(_scan_sync, path, host, port)


def _scan_sync(path: Path, host: str, port: int) -> ModuleResult:
    start = time.monotonic()
    try:
        import clamd
        cd = clamd.ClamdNetworkSocket(host=host, port=port, timeout=30)
        cd.ping()
        result = cd.scan(str(path))
        duration = time.monotonic() - start

        if result is None:
            return ModuleResult(
                module_name="clamav",
                risk_score=0,
                metadata={"verdict": "clean", "duration": duration},
            )

        file_result = result.get(str(path))
        if file_result is None:
            return ModuleResult(
                module_name="clamav",
                risk_score=0,
                metadata={"verdict": "clean", "duration": duration},
            )

        status, detection_name = file_result
        if status == "FOUND":
            return ModuleResult(
                module_name="clamav",
                risk_score=90,
                detection_names=[detection_name],
                detection_reasons=[f"ClamAV detected: {detection_name}"],
                metadata={"verdict": "malicious", "detection": detection_name, "duration": duration},
            )

        return ModuleResult(
            module_name="clamav",
            risk_score=0,
            metadata={"verdict": "clean", "duration": duration},
        )

    except Exception as exc:
        logger.warning("ClamAV scan failed: %s", exc)
        return ModuleResult(
            module_name="clamav",
            risk_score=0,
            error=str(exc),
            metadata={"status": "unavailable"},
        )
