"""
Aegis Reputation Engine
Evaluates file reputation based on hashes, names, extensions, and publisher info.
"""
import asyncio
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from intelligence.local_db import (
    is_malware_hash,
    is_token_grabber_hash,
    is_whitelisted_hash,
)
from utils.logging_setup import get_logger

logger = get_logger("scanner.reputation")

# =============================================================
# Extension reputation categories
# =============================================================

HIGH_RISK_EXTENSIONS: set[str] = {
    ".exe", ".dll", ".sys", ".drv", ".ocx", ".scr", ".cpl", ".com",
    ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".ps1xml",
    ".vbs", ".vbe", ".wsf", ".wsh", ".hta",
    ".msi", ".msp", ".mst",
    ".reg",
    ".lnk",
    ".pif",
    ".jar", ".war", ".ear",
    ".apk", ".dex",
    ".swf",
    ".scpt", ".applescript",
}

MEDIUM_RISK_EXTENSIONS: set[str] = {
    ".py", ".rb", ".pl", ".php", ".js", ".ts",
    ".lua", ".sh", ".bash", ".zsh", ".ksh",
    ".r", ".groovy", ".scala",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".dotm", ".xlam", ".xltm", ".ppam", ".ppsm",
    ".rtf",
    ".iso", ".img", ".dmg",
    ".deb", ".rpm",
    ".so", ".dylib",
    ".pyc", ".pyo",
}

SAFE_EXTENSIONS: set[str] = {
    ".txt", ".md", ".rst", ".csv",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
    ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".aac",
    ".avi", ".mkv", ".mov", ".wmv",
    ".pdf",
    ".docx", ".xlsx", ".pptx",
    ".odt", ".ods", ".odp",
    ".zip", ".tar", ".gz", ".7z", ".rar",
    ".json", ".xml", ".yaml", ".yml",
    ".css", ".html", ".htm",
    ".svg",
    ".ttf", ".otf", ".woff", ".woff2",
}

# Known malicious filename patterns
MALICIOUS_FILENAME_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r'\b(?:payload|shellcode|exploit|backdoor|rootkit|trojan|ransomware|crypter|loader|dropper|stager)\b', re.I), "Known-malicious keyword in filename", 75),
    (re.compile(r'\btoken.?grab(?:ber)?\b', re.I), "Token grabber filename", 90),
    (re.compile(r'\bkeylog(?:ger)?\b', re.I), "Keylogger filename", 85),
    (re.compile(r'\bstealer?\b', re.I), "Stealer tool filename", 80),
    (re.compile(r'\bmimikatz\b', re.I), "Mimikatz tool reference", 95),
    (re.compile(r'\bmetasploit\b', re.I), "Metasploit reference", 90),
    (re.compile(r'\b(?:msfvenom|meterpreter|msfconsole)\b', re.I), "Metasploit framework tool", 90),
    (re.compile(r'\bcobalt.?strike\b', re.I), "Cobalt Strike reference", 90),
    (re.compile(r'\b(?:invoice|receipt|payment).*\.exe$', re.I), "Fake invoice executable", 75),
    (re.compile(r'(?:invoice|receipt|statement|shipment|package)_\d+\.exe$', re.I), "Social-engineering executable name", 70),
    (re.compile(r'\.exe\.', re.I), "Double extension deception", 65),
    (re.compile(r'\.pdf\.', re.I), "Fake PDF extension", 60),
    (re.compile(r'\x00', re.I), "Null byte in filename (evasion)", 55),
    (re.compile(r'(?:free|crack|keygen|patch|activator|license).*(?:\.exe|\.bat|\.ps1)', re.I), "Software crack/keygen executable", 70),
    (re.compile(r'(?:update|setup|install|upgrade).*\.(?:bat|cmd|ps1|vbs)', re.I), "Fake update script", 55),
    (re.compile(r'(?:xmrig|ethminer|nicehash|bfgminer|cgminer)', re.I), "Crypto miner binary", 90),
]

# Extension disguise detection
EXTENSION_DISGUISE_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r'\.(?:jpg|png|gif|pdf|txt|docx?)\.(?:exe|bat|cmd|ps1|vbs|js|hta|scr|pif|com|cpl)$', re.I),
     "Double extension disguise (image/doc + executable)", 80),
    (re.compile(r'\u202e', re.I),  # Right-to-left override unicode character
     "Right-to-left override character in filename (Unicode trick)", 85),
    (re.compile(r'[\u0400-\u04ff]'),  # Cyrillic characters in filename
     "Non-ASCII Cyrillic characters in filename", 40),
    (re.compile(r'\s{3,}'),  # Excessive whitespace before extension
     "Excessive whitespace in filename (extension disguise)", 50),
]


@dataclass
class ReputationResult:
    """Detailed reputation assessment result."""
    extension_risk: str = "unknown"       # "high", "medium", "low", "safe"
    extension_score: int = 0
    filename_score: int = 0
    filename_findings: list[str] = field(default_factory=list)
    is_whitelisted: bool = False
    is_blacklisted: bool = False
    overall_score: int = 0


def assess_extension_reputation(extension: str) -> tuple[str, int]:
    """Assess the risk level of a file extension."""
    ext = extension.lower()
    if ext in HIGH_RISK_EXTENSIONS:
        return "high", 40
    if ext in MEDIUM_RISK_EXTENSIONS:
        return "medium", 15
    if ext in SAFE_EXTENSIONS:
        return "safe", 0
    return "unknown", 10  # Unknown extensions get slight suspicion


def assess_filename_reputation(filename: str) -> tuple[int, list[str]]:
    """Assess the reputation of a filename for suspicious patterns."""
    scores = []
    findings = []
    seen = set()

    for pattern, description, score in MALICIOUS_FILENAME_PATTERNS:
        if description not in seen and pattern.search(filename):
            scores.append(score)
            findings.append(description)
            seen.add(description)

    for pattern, description, score in EXTENSION_DISGUISE_PATTERNS:
        if description not in seen and pattern.search(filename):
            scores.append(score)
            findings.append(description)
            seen.add(description)

    return min(100, max(scores, default=0)), findings


async def assess_file_reputation(
    path: Path,
    sha256: str,
    filename: str,
    extension: str,
    repository = None,
    guild_id: Optional[str] = None,
) -> ModuleResult:
    """Assess the reputation of a file using all available signals."""
    return await asyncio.to_thread(
        _assess_sync, path, sha256, filename, extension, repository, guild_id
    )


def _assess_sync(
    path: Path,
    sha256: str,
    filename: str,
    extension: str,
    repository,
    guild_id: Optional[str],
) -> ModuleResult:
    """Synchronous reputation assessment."""
    detection_names: list[str] = []
    detection_reasons: list[str] = []
    scores: list[int] = []
    result = ReputationResult()

    # 1. Check local DB intelligence whitelist/blacklist
    sha256_lower = sha256.lower()
    if is_whitelisted_hash(sha256_lower):
        result.is_whitelisted = True
        return ModuleResult(
            module_name="reputation",
            risk_score=0,
            metadata={"status": "whitelisted", "sha256": sha256, "source": "local_intel"},
        )

    # 2. Check guild-specific whitelist
    if repository and repository.is_hash_whitelisted(sha256_lower, guild_id):
        result.is_whitelisted = True
        return ModuleResult(
            module_name="reputation",
            risk_score=0,
            metadata={"status": "whitelisted", "sha256": sha256, "source": "guild_whitelist"},
        )

    # 3. Check local DB intelligence blacklist
    if is_malware_hash(sha256_lower) or is_token_grabber_hash(sha256_lower):
        result.is_blacklisted = True
        reason = "Known token grabber" if is_token_grabber_hash(sha256_lower) else "Known malware"
        return ModuleResult(
            module_name="reputation",
            risk_score=100,
            detection_names=["Reputation:BlacklistedHash"],
            detection_reasons=[f"File hash exists in local intelligence blacklist: {reason}"],
            metadata={"sha256": sha256, "blacklisted": True, "source": "local_intel"},
        )

    # 4. Extension reputation
    ext_category, ext_score = assess_extension_reputation(extension)
    result.extension_risk = ext_category
    result.extension_score = ext_score
    if ext_score > 0:
        scores.append(ext_score)
        if ext_category == "high":
            detection_names.append(f"Reputation:HighRiskExtension")
            detection_reasons.append(f"Extension '{extension}' is high-risk and commonly used by malware")
        elif ext_category == "medium":
            detection_names.append(f"Reputation:MediumRiskExtension")
            detection_reasons.append(f"Extension '{extension}' is medium-risk")
        else:
            detection_names.append(f"Reputation:UnknownExtension")
            detection_reasons.append(f"Unknown extension '{extension}' — reputation cannot be determined")

    # 5. Filename reputation
    filename_score, filename_findings = assess_filename_reputation(filename)
    result.filename_score = filename_score
    result.filename_findings = filename_findings
    if filename_score > 0:
        scores.append(filename_score)
        detection_names.append("Reputation:SuspiciousFilename")
        for finding in filename_findings[:5]:
            detection_reasons.append(f"Filename indicator: {finding}")

    final_score = min(100, max(scores, default=0))
    result.overall_score = final_score

    return ModuleResult(
        module_name="reputation",
        risk_score=final_score,
        detection_names=list(dict.fromkeys(detection_names)),
        detection_reasons=list(dict.fromkeys(detection_reasons)),
        metadata={
            "extension_risk": result.extension_risk,
            "filename_findings": result.filename_findings,
            "is_whitelisted": result.is_whitelisted,
            "is_blacklisted": result.is_blacklisted,
        },
    )
