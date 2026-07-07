import asyncio
import json
import subprocess
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.capa")

SUSPICIOUS_CAPABILITIES = {
    "persist via registry": 70,
    "create process": 50,
    "inject process": 85,
    "encrypt data": 45,
    "obfuscate data": 60,
    "communicate via http": 40,
    "communicate via ftp": 45,
    "communicate via smtp": 45,
    "resolve dns": 35,
    "capture screenshot": 65,
    "keylog": 90,
    "access clipboard": 60,
    "spawn thread": 35,
    "allocate memory": 25,
    "write to memory": 40,
    "enumerate files": 30,
    "read credentials": 90,
    "disable security": 80,
    "bypass antivirus": 85,
    "compile code": 55,
    "run shell": 70,
}


async def scan_with_capa(path: Path, capa_path: str) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path, capa_path)


def _scan_sync(path: Path, capa_path: str) -> ModuleResult:
    try:
        result = subprocess.run(
            [capa_path, "-j", str(path)],
            capture_output=True,
            text=True,
            timeout=60,
        )

        if result.returncode not in (0, 1):
            return ModuleResult(
                module_name="capa",
                risk_score=0,
                error=f"capa exited with {result.returncode}",
            )

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return ModuleResult(
                module_name="capa",
                risk_score=0,
                error="Failed to parse capa output",
            )

        capabilities = data.get("rules", {})
        if not capabilities:
            return ModuleResult(
                module_name="capa",
                risk_score=0,
                metadata={"status": "no_capabilities"},
            )

        detection_names = []
        detection_reasons = []
        max_score = 0

        for cap_name, cap_data in capabilities.items():
            cap_lower = cap_name.lower()
            score = 0
            for pattern, s in SUSPICIOUS_CAPABILITIES.items():
                if pattern in cap_lower:
                    score = max(score, s)
            if score > 0:
                max_score = max(max_score, score)
                detection_names.append(f"CAPA:{cap_name}")
                detection_reasons.append(f"Executable capability detected: {cap_name}")

        return ModuleResult(
            module_name="capa",
            risk_score=max_score,
            detection_names=detection_names,
            detection_reasons=detection_reasons,
            metadata={"capabilities": list(capabilities.keys())},
        )

    except FileNotFoundError:
        return ModuleResult(
            module_name="capa",
            risk_score=0,
            error="capa not installed",
        )
    except subprocess.TimeoutExpired:
        return ModuleResult(
            module_name="capa",
            risk_score=0,
            error="capa timed out",
        )
    except Exception as exc:
        logger.warning("capa scan failed: %s", exc)
        return ModuleResult(
            module_name="capa",
            risk_score=0,
            error=str(exc),
        )
