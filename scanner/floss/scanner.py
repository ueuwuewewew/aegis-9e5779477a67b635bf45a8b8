import asyncio
import json
import re
import subprocess
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.floss")

SUSPICIOUS_STRING_PATTERNS = [
    (re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/", re.I), "Discord webhook URL", 75),
    (re.compile(r"mimi(?:katz|kaz)", re.I), "Mimikatz reference", 95),
    (re.compile(r"sekurlsa", re.I), "Credential dumping tool reference", 90),
    (re.compile(r"net\s+user\s+/add", re.I), "User account creation command", 80),
    (re.compile(r"reg\s+add.*\\run", re.I), "Registry persistence command", 75),
    (re.compile(r"powershell.*-enc", re.I), "Encoded PowerShell command", 70),
    (re.compile(r"invoke-expression|iex\s*\(", re.I), "PowerShell Invoke-Expression", 65),
    (re.compile(r"downloadstring|downloadfile|webclient", re.I), "Web download function", 55),
    (re.compile(r"vaultcmd|credentialmanager", re.I), "Credential manager access", 80),
    (re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", re.I), "IP-based URL", 50),
    (re.compile(r"cmd(?:\.exe)?\s*/c", re.I), "Command execution", 40),
    (re.compile(r"wscript|cscript", re.I), "Script host execution", 45),
    (re.compile(r"runas\s*/", re.I), "Privilege escalation attempt", 70),
    (re.compile(r"schtasks\s*/create", re.I), "Scheduled task creation", 65),
    (re.compile(r"netsh.*firewall", re.I), "Firewall modification", 75),
    (re.compile(r"token_?grab|discord.*token", re.I), "Token grabber reference", 90),
    (re.compile(r"stratum\+tcp://", re.I), "Crypto mining pool URL", 85),
    (re.compile(r"xmrig|nicehash|ethminer|cgminer", re.I), "Crypto miner binary reference", 85),
]


async def scan_with_floss(path: Path, floss_path: str) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path, floss_path)


def _scan_sync(path: Path, floss_path: str) -> ModuleResult:
    try:
        result = subprocess.run(
            [floss_path, "--json", str(path)],
            capture_output=True,
            text=True,
            timeout=120,
        )

        strings_to_analyze = []

        if result.returncode == 0:
            try:
                data = json.loads(result.stdout)
                strings_to_analyze.extend(data.get("strings", {}).get("decoded_strings", []))
                strings_to_analyze.extend(data.get("strings", {}).get("stack_strings", []))
                strings_to_analyze.extend(data.get("strings", {}).get("tight_strings", []))
            except json.JSONDecodeError:
                strings_to_analyze.extend(result.stdout.splitlines())

        detection_names = []
        detection_reasons = []
        max_score = 0
        seen_patterns = set()

        for s in strings_to_analyze:
            for pattern, description, score in SUSPICIOUS_STRING_PATTERNS:
                if pattern.search(s) and description not in seen_patterns:
                    seen_patterns.add(description)
                    max_score = max(max_score, score)
                    detection_names.append(f"FLOSS:{description}")
                    detection_reasons.append(
                        f"Suspicious string extracted by FLOSS: {description} — '{s[:80]}'"
                    )

        return ModuleResult(
            module_name="floss",
            risk_score=max_score,
            detection_names=detection_names,
            detection_reasons=detection_reasons,
            metadata={"strings_analyzed": len(strings_to_analyze)},
        )

    except FileNotFoundError:
        return ModuleResult(
            module_name="floss",
            risk_score=0,
            error="floss not installed",
        )
    except subprocess.TimeoutExpired:
        return ModuleResult(
            module_name="floss",
            risk_score=0,
            error="floss timed out",
        )
    except Exception as exc:
        logger.warning("FLOSS scan failed: %s", exc)
        return ModuleResult(
            module_name="floss",
            risk_score=0,
            error=str(exc),
        )
