import asyncio
import json
import subprocess
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.die")

SUSPICIOUS_PACKERS = {
    "upx": ("UPX packer detected", 45),
    "themida": ("Themida protector detected", 70),
    "vmprotect": ("VMProtect detected", 75),
    "asprotect": ("ASProtect detected", 65),
    "obsidium": ("Obsidium protector detected", 65),
    "enigma": ("Enigma Protector detected", 65),
    "pecompact": ("PECompact packer detected", 50),
    "aspack": ("ASPack packer detected", 50),
    "nsis": ("NSIS installer", 20),
    "mpress": ("MPRESS packer detected", 45),
    "armadillo": ("Armadillo protector detected", 60),
    "exe32pack": ("Exe32Pack packer detected", 45),
    "petite": ("Petite packer detected", 40),
}


async def scan_with_die(path: Path, die_path: str) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path, die_path)


def _scan_sync(path: Path, die_path: str) -> ModuleResult:
    try:
        result = subprocess.run(
            [die_path, "--json", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode != 0:
            return ModuleResult(
                module_name="die",
                risk_score=0,
                error=f"DIE exited with {result.returncode}",
            )

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return ModuleResult(
                module_name="die",
                risk_score=0,
                error="Failed to parse DIE output",
            )

        detections = []
        if isinstance(data, dict):
            detections = data.get("detects", [])
        elif isinstance(data, list):
            detections = data

        detection_names = []
        detection_reasons = []
        max_score = 0
        metadata = {"binary_type": "", "architecture": "", "compiler": "", "packer": ""}

        for det in detections:
            det_type = det.get("type", "").lower()
            det_name = det.get("name", "")
            det_version = det.get("version", "")

            if det_type == "format":
                metadata["binary_type"] = det_name
            elif det_type == "arch":
                metadata["architecture"] = det_name
            elif det_type == "compiler":
                metadata["compiler"] = f"{det_name} {det_version}".strip()
            elif det_type in ("packer", "protector", "sfx"):
                metadata["packer"] = f"{det_name} {det_version}".strip()
                name_lower = det_name.lower()
                for packer_key, (reason_text, score) in SUSPICIOUS_PACKERS.items():
                    if packer_key in name_lower:
                        max_score = max(max_score, score)
                        detection_names.append(f"DIE:{det_name}")
                        detection_reasons.append(reason_text)
                        break

        return ModuleResult(
            module_name="die",
            risk_score=max_score,
            detection_names=detection_names,
            detection_reasons=detection_reasons,
            metadata=metadata,
        )

    except FileNotFoundError:
        return ModuleResult(
            module_name="die",
            risk_score=0,
            error="Detect-It-Easy not installed",
        )
    except subprocess.TimeoutExpired:
        return ModuleResult(
            module_name="die",
            risk_score=0,
            error="DIE timed out",
        )
    except Exception as exc:
        logger.warning("DIE scan failed: %s", exc)
        return ModuleResult(
            module_name="die",
            risk_score=0,
            error=str(exc),
        )
