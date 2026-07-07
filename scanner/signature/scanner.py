"""
Aegis Signature Scanner
Binary pattern matching with wildcard support and hash-based detection.
All algorithms are original implementations.
"""
import asyncio
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.signature")

SIGNATURE_DB: list[tuple[str, str, int, str]] = [
    ("Meterpreter:ReverseTCP", "FC E8 8? 00 00 00 60 89 E5 31 D2 64 8B 52 30", 95, "Meterpreter reverse TCP shellcode stub"),
    ("Mimikatz:Sekurlsa", "73 65 6B 75 72 6C 73 61", 95, "Mimikatz sekurlsa module string"),
    ("Packer:UPX", "55 50 58 21", 45, "UPX packer magic bytes"),
    ("Miner:XMRig", "78 6D 72 69 67", 85, "XMRig miner binary string"),
    ("TokenGrabber:Webhook", "64 69 73 63 6F 72 64 61 70 70 2E 63 6F 6D 2F 61 70 69 2F 77 65 62 68 6F 6F 6B 73", 80, "Discord webhook API URL"),
    ("Shellcode:NOPSled", "90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90", 40, "NOP sled shellcode indicator"),
    ("Shellcode:Base64PE", "54 56 71 51 41 41 4D 41 41 41 41 45 41 41 41 41", 70, "Base64-encoded PE MZ header"),
    ("Execution:CmdC", "63 6D 64 2E 65 78 65 20 2F 63", 35, "cmd.exe /c execution"),
    ("Execution:PSEncoded", "70 6F 77 65 72 73 68 65 6C 6C 2E 65 78 65 20 2D", 65, "PowerShell encoded execution"),
    ("Ransomware:ShadowDelete", "76 73 73 61 64 6D 69 6E 20 64 65 6C 65 74 65 20 73 68 61 64 6F 77 73", 90, "VSS shadow copy deletion command"),
    ("Miner:Stratum", "73 74 72 61 74 75 6D 2B 74 63 70", 85, "Stratum mining pool protocol"),
    ("EICAR:TestFile", "58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A", 100, "EICAR antivirus test file"),
]

FRAGMENT_DB: set[str] = set()


@dataclass
class SignatureMatch:
    """A match from the signature scanner."""
    name: str
    description: str
    risk_score: int
    offset: int


def _hex_pattern_to_bytes(hex_pattern: str) -> tuple[bytes, bytes]:
    """
    Convert a hex pattern string with '??' wildcards to:
    - pattern_bytes: the bytes to match (wildcards as 0x00)
    - wildcard_mask: 0xFF for real bytes, 0x00 for wildcards
    """
    parts = hex_pattern.strip().split()
    pattern = bytearray()
    mask = bytearray()
    for part in parts:
        if part == '??':
            pattern.append(0x00)
            mask.append(0x00)
        else:
            pattern.append(int(part, 16))
            mask.append(0xFF)
    return bytes(pattern), bytes(mask)


def _bmh_search(data: bytes, pattern: bytes, mask: bytes) -> list[int]:
    """
    Boyer-Moore-Horspool search with wildcard mask support.
    Returns list of offsets where the pattern matches.
    """
    n = len(data)
    m = len(pattern)
    if m == 0 or n < m:
        return []

    skip = [m] * 256
    for i in range(m - 1):
        if mask[i] == 0xFF:
            skip[pattern[i]] = m - 1 - i

    matches = []
    i = m - 1
    while i < n:
        j = m - 1
        k = i
        while j >= 0 and (mask[j] == 0x00 or data[k] == pattern[j]):
            j -= 1
            k -= 1
        if j < 0:
            matches.append(k + 1)
        last_byte = data[i]
        i += skip[last_byte]

    return matches


def _scan_signatures(data: bytes) -> list[SignatureMatch]:
    """Scan binary data against all signatures in the database."""
    matches = []
    seen_names: set[str] = set()

    for name, hex_pat, score, description in SIGNATURE_DB:
        if name in seen_names:
            continue
        try:
            pattern, mask = _hex_pattern_to_bytes(hex_pat)
            offsets = _bmh_search(data, pattern, mask)
            if offsets:
                matches.append(SignatureMatch(
                    name=name,
                    description=description,
                    risk_score=score,
                    offset=offsets[0],
                ))
                seen_names.add(name)
        except Exception as exc:
            logger.debug("Signature scan error for %s: %s", name, exc)

    return matches


def _scan_sync(path: Path) -> ModuleResult:
    """Synchronous signature scan implementation."""
    try:
        data = path.read_bytes()
    except Exception as exc:
        return ModuleResult(module_name="signature", risk_score=0, error=str(exc))

    matches = _scan_signatures(data)
    if not matches:
        return ModuleResult(
            module_name="signature",
            risk_score=0,
            metadata={"status": "clean", "signatures_checked": len(SIGNATURE_DB)},
        )

    detection_names = [f"Sig:{m.name}" for m in matches]
    detection_reasons = [f"Signature match: {m.name} at offset {m.offset} — {m.description}" for m in matches]
    max_score = max(m.risk_score for m in matches)

    return ModuleResult(
        module_name="signature",
        risk_score=max_score,
        detection_names=detection_names,
        detection_reasons=detection_reasons,
        metadata={
            "matches": len(matches),
            "signatures_checked": len(SIGNATURE_DB),
            "match_names": [m.name for m in matches],
        },
    )


async def scan_with_signatures(path: Path) -> ModuleResult:
    """Asynchronously scan a file against the signature database."""
    return await asyncio.to_thread(_scan_sync, path)


def add_signature(name: str, hex_pattern: str, risk_score: int, description: str) -> None:
    """Dynamically add a signature to the runtime database."""
    SIGNATURE_DB.append((name, hex_pattern, risk_score, description))
    logger.info("Added signature: %s", name)
