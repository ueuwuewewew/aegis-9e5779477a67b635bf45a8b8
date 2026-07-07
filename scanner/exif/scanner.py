import asyncio
import json
import re
import subprocess
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.exif")

SENSITIVE_EXIF_KEYS = {
    "GPS Latitude", "GPS Longitude", "GPS Position", "GPS Altitude",
    "Creator Tool", "Author", "Artist", "Owner Name",
    "Windows XP Author", "Windows XP Comment",
    "Device Serial Number", "Camera Serial Number",
    "Image Unique ID",
}

SUSPICIOUS_EXIF_PATTERNS = [
    (re.compile(r"https?://[^\s]+", re.I), "Embedded URL in metadata", 30),
    (re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", re.I), "Embedded IP address in metadata", 25),
]


async def scan_with_exiftool(path: Path, exiftool_path: str) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path, exiftool_path)


def _scan_sync(path: Path, exiftool_path: str) -> ModuleResult:
    try:
        result = subprocess.run(
            [exiftool_path, "-j", "-a", str(path)],
            capture_output=True,
            text=True,
            timeout=15,
        )

        if result.returncode != 0:
            return ModuleResult(
                module_name="exif",
                risk_score=0,
                error=f"ExifTool exited with {result.returncode}",
            )

        try:
            data_list = json.loads(result.stdout)
            data = data_list[0] if data_list else {}
        except (json.JSONDecodeError, IndexError):
            return ModuleResult(
                module_name="exif",
                risk_score=0,
                error="Failed to parse ExifTool output",
            )

        detection_reasons = []
        max_score = 0
        sensitive_found = []

        for key, value in data.items():
            if key in SENSITIVE_EXIF_KEYS and value:
                sensitive_found.append(key)

            value_str = str(value)
            for pattern, description, score in SUSPICIOUS_EXIF_PATTERNS:
                if pattern.search(value_str):
                    max_score = max(max_score, score)
                    detection_reasons.append(f"{description} in field: {key}")

        safe_metadata = {
            k: v for k, v in data.items()
            if k not in {"SourceFile"} and isinstance(v, (str, int, float, bool))
        }

        if sensitive_found:
            detection_reasons.append(f"File contains sensitive metadata: {', '.join(sensitive_found)}")

        return ModuleResult(
            module_name="exif",
            risk_score=max_score,
            detection_reasons=detection_reasons,
            metadata={"exif": safe_metadata, "sensitive_keys": sensitive_found},
        )

    except FileNotFoundError:
        return ModuleResult(
            module_name="exif",
            risk_score=0,
            error="ExifTool not installed",
        )
    except subprocess.TimeoutExpired:
        return ModuleResult(
            module_name="exif",
            risk_score=0,
            error="ExifTool timed out",
        )
    except Exception as exc:
        logger.warning("ExifTool scan failed: %s", exc)
        return ModuleResult(
            module_name="exif",
            risk_score=0,
            error=str(exc),
        )
