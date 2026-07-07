"""
Aegis Heuristic Analyzer
Detects suspicious file characteristics through behavioral and structural analysis.
Designed to minimize false positives by applying file-type-aware checks.
"""
import asyncio
import math
import re
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.heuristic")

# Entropy thresholds — raised to reduce false positives on compressed/encrypted legit files
ENTROPY_HIGH = 7.6       # Elevated: compressed/encrypted (many legit files land here)
ENTROPY_VERY_HIGH = 7.9  # Very high: almost certainly packed/encrypted (rare in legit files)

# Extensions that inherently have high entropy (compressed) — skip entropy check for these
HIGH_ENTROPY_BY_DESIGN = {
    ".zip", ".gz", ".7z", ".rar", ".bz2", ".xz", ".zst", ".lz4",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".heic",
    ".mp3", ".mp4", ".aac", ".ogg", ".flac", ".wav", ".m4a",
    ".avi", ".mkv", ".mov", ".wmv", ".webm",
    ".pdf",   # PDF streams are routinely compressed
    ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",  # OOXML = ZIP internally
    ".apk", ".jar", ".whl", ".egg",
}

# Extensions that are pure binary — skip string/obfuscation checks
BINARY_ONLY_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".ico", ".webp",
    ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".aac", ".m4a",
    ".avi", ".mkv", ".mov", ".wmv",
    ".zip", ".gz", ".7z", ".rar", ".bz2",
    ".ttf", ".otf", ".woff", ".woff2",
}

# Extensions that are text/code — apply obfuscation checks
SCRIPT_EXTENSIONS = {
    ".ps1", ".bat", ".cmd", ".vbs", ".js", ".ts", ".py",
    ".sh", ".php", ".rb", ".pl", ".lua", ".r",
    ".hta", ".wsf", ".jse", ".vbe",
}

# Extensions that are executables — apply full checks
EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".drv", ".ocx", ".scr", ".com", ".pif",
    ".cpl", ".msi", ".msp",
}

# Suspicious string patterns — ONLY applied to executables and scripts
# Scores are calibrated to reflect actual threat severity
SUSPICIOUS_STRING_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    # Very high confidence — these strings almost never appear in benign files
    (re.compile(rb'your.{1,40}files.{1,40}(?:encrypted|locked)', re.I | re.S), "Ransomware note pattern", 92),
    (re.compile(rb'vssadmin\s+delete\s+shadows', re.I), "Shadow copy deletion command", 90),
    (re.compile(rb'stratum\+(?:tcp|ssl|tls)://', re.I), "Mining stratum protocol URL", 90),
    (re.compile(rb'xmrig', re.I), "XMRig miner binary reference", 88),
    (re.compile(rb'(?:steal|grab|harvest).{0,30}(?:password|credential|cookie|token)', re.I | re.S), "Credential harvesting string", 85),
    (re.compile(rb'discord.{0,20}token.{0,20}(?:grab|steal|log|send)', re.I | re.S), "Discord token stealer pattern", 88),

    # High confidence — strong indicators, rarely in benign files
    (re.compile(rb'CreateRemoteThread', re.I), "Remote thread injection API", 78),
    (re.compile(rb'WriteProcessMemory', re.I), "Cross-process memory write API", 75),
    (re.compile(rb'VirtualAllocEx', re.I), "Remote memory allocation API", 73),
    (re.compile(rb'(?:/gate|/panel|/checkin|/report)\\.php', re.I), "C2 PHP path pattern", 72),
    (re.compile(rb'SetWindowsHookEx', re.I), "Keyboard/mouse hook API (keylogger indicator)", 70),

    # Medium confidence — suspicious but appear in some security tools
    (re.compile(rb'URLDownloadToFile', re.I), "HTTP file download API", 55),
    (re.compile(rb'schtasks\s+/create', re.I), "Scheduled task creation", 60),
    (re.compile(rb'GetAsyncKeyState', re.I), "Async key state API", 58),

    # Lower confidence — common in legit tools too, but worth noting
    (re.compile(rb'CurrentVersion\\\\Run\b', re.I), "Registry autorun key", 45),
    (re.compile(rb'IsDebuggerPresent', re.I), "Anti-debug check", 35),
]

# Script-only obfuscation patterns — ONLY applied to text/script files
SCRIPT_OBFUSCATION_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(rb'\[System\.Convert\]::FromBase64String', re.I), "PowerShell base64 decode", 72),
    (re.compile(rb'invoke-expression\s*\(|(?<![a-z])iex\s*\(', re.I), "PowerShell Invoke-Expression (IEX)", 68),
    (re.compile(rb'chr\(\d+\)\s*\+\s*chr\(\d+\)\s*\+\s*chr\(\d+\)', re.I), "Character code concatenation (3+ chars)", 58),
    (re.compile(rb'String\.fromCharCode\(\d+,\d+,\d+', re.I), "JS fromCharCode obfuscation", 55),
    (re.compile(rb'\\\\x[0-9a-f]{2}(?:\\\\x[0-9a-f]{2}){15,}', re.I), "Long hex escape sequence payload", 65),
    (re.compile(rb'(?:^|[;\n])\s*eval\s*\(', re.I | re.M), "eval() with standalone call", 50),
    # Long hex blob — only flag if very long (300+ chars) to avoid matching hashes
    (re.compile(rb'(?<![0-9a-f])[0-9a-f]{300,}(?![0-9a-f])', re.I), "Very long hex string (300+ chars)", 42),
]

# Embedded executable magic bytes — only look for these in non-archive, non-PDF files
# Key: the signature bytes; Value: (name, minimum_offset_from_start)
EMBEDDED_EXEC_PATTERNS = [
    (b'\x4d\x5a', 'Embedded PE (MZ header)', 64),         # Must be at least 64 bytes in
    (b'\x7f\x45\x4c\x46', 'Embedded ELF executable', 16),
    (b'\xca\xfe\xba\xbe', 'Embedded Mach-O binary', 16),
]


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of binary data."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy


def _find_embedded_executables(data: bytes) -> list[tuple[str, int]]:
    """Find embedded executable signatures at non-trivial offsets."""
    found = []
    for sig, name, min_offset in EMBEDDED_EXEC_PATTERNS:
        offset = min_offset
        while True:
            pos = data.find(sig, offset)
            if pos == -1:
                break
            # Extra validation for MZ: check that offset is plausible (aligned, not random bytes)
            if sig == b'\x4d\x5a':
                # Verify it looks like a real PE header stub: check e_lfanew field exists
                if pos + 64 <= len(data):
                    # The PE offset pointer at bytes 0x3c-0x3f must point to a valid location
                    e_lfanew_offset = pos + 0x3c
                    if e_lfanew_offset + 4 <= len(data):
                        import struct
                        e_lfanew = struct.unpack_from('<I', data, e_lfanew_offset)[0]
                        pe_offset = pos + e_lfanew
                        if pe_offset + 4 <= len(data) and data[pe_offset:pe_offset+2] == b'PE':
                            found.append((name, pos))
            else:
                found.append((name, pos))
            offset = pos + 1
            if len(found) >= 5:
                break
    return found


def _analyze_sync(path: Path) -> ModuleResult:
    """Synchronous heuristic analysis — file-type aware to minimize false positives."""
    try:
        data = path.read_bytes()
    except Exception as exc:
        return ModuleResult(module_name="heuristic", risk_score=0, error=str(exc))

    ext = path.suffix.lower()
    detection_names: list[str] = []
    detection_reasons: list[str] = []
    scores: list[int] = []
    metadata: dict = {}

    # ── 1. Entropy check (skip for inherently compressed/encrypted formats) ──
    if ext not in HIGH_ENTROPY_BY_DESIGN:
        entropy = _shannon_entropy(data)
        metadata['entropy'] = round(entropy, 4)
        if entropy >= ENTROPY_VERY_HIGH:
            scores.append(45)
            detection_names.append("Heuristic:VeryHighEntropy")
            detection_reasons.append(
                f"File entropy is very high ({entropy:.3f}/8.0) — likely packed or encrypted"
            )
        elif entropy >= ENTROPY_HIGH:
            scores.append(25)
            detection_names.append("Heuristic:HighEntropy")
            detection_reasons.append(
                f"File entropy is elevated ({entropy:.3f}/8.0) — possible compression or obfuscation"
            )

    # ── 2. Embedded executable detection (only for executable/office/script types) ──
    # Skip for file types that legitimately embed binary content (PDF, ZIP, images)
    if ext not in HIGH_ENTROPY_BY_DESIGN and ext not in BINARY_ONLY_EXTENSIONS:
        embedded = _find_embedded_executables(data)
        if embedded:
            metadata['embedded_executables'] = [{'type': t, 'offset': o} for t, o in embedded]
            scores.append(65)
            detection_names.append("Heuristic:EmbeddedExecutable")
            detection_reasons.append(
                f"Found {len(embedded)} embedded executable(s): {', '.join(set(t for t, _ in embedded[:3]))}"
            )

    # ── 3. Suspicious string scanning (only for executables and scripts) ──
    if ext in EXECUTABLE_EXTENSIONS or ext in SCRIPT_EXTENSIONS or (
        not ext and len(data) > 100 and data[:2] == b'MZ'
    ):
        seen: set[str] = set()
        for pattern, description, score in SUSPICIOUS_STRING_PATTERNS:
            if description not in seen and pattern.search(data):
                scores.append(score)
                tag = "Heuristic:" + re.sub(r'[^a-zA-Z0-9]', '_', description)
                detection_names.append(tag)
                detection_reasons.append(f"Suspicious string indicator: {description}")
                seen.add(description)
        metadata['suspicious_strings'] = len(seen)

    # ── 4. Script obfuscation detection (only for scripts and text-based files) ──
    if ext in SCRIPT_EXTENSIONS or (not ext and len(data) < 5_000_000 and _is_likely_text(data)):
        seen_obf: set[str] = set()
        obf_max_score = 0
        obf_found = []
        for pattern, description, score in SCRIPT_OBFUSCATION_PATTERNS:
            if description not in seen_obf and pattern.search(data):
                seen_obf.add(description)
                obf_found.append(description)
                obf_max_score = max(obf_max_score, score)
        if obf_found:
            scores.append(obf_max_score)
            detection_names.append("Heuristic:CodeObfuscation")
            detection_reasons.append(
                f"Script obfuscation detected: {', '.join(obf_found[:3])}"
            )
        metadata['obfuscation_indicators'] = len(obf_found)

    # ── 5. NOP sled detection (executables only) ──
    if ext in EXECUTABLE_EXTENSIONS or (not ext and data[:2] == b'MZ'):
        if len(data) > 64:
            nop_runs = 0
            run_length = 0
            for b in data[:min(len(data), 65536)]:
                if b == 0x90:
                    run_length += 1
                    if run_length >= 16:
                        nop_runs += 1
                        run_length = 0
                else:
                    run_length = 0
            if nop_runs > 0:
                scores.append(38)
                detection_names.append("Heuristic:NOPSled")
                detection_reasons.append(f"NOP sled pattern detected ({nop_runs} occurrence(s)) — shellcode indicator")
                metadata['nop_sleds'] = nop_runs

    # ── Combine scores: use weighted sum approach (not just max) ──
    # Sort descending: first score gets full weight, subsequent get diminishing returns
    if scores:
        scores_sorted = sorted(scores, reverse=True)
        final_score = scores_sorted[0]
        for i, s in enumerate(scores_sorted[1:], start=1):
            # Each additional indicator adds diminishing contribution
            final_score += s * (0.4 ** i)
        final_score = min(100, int(final_score))
    else:
        final_score = 0

    return ModuleResult(
        module_name="heuristic",
        risk_score=final_score,
        detection_names=list(dict.fromkeys(detection_names)),
        detection_reasons=list(dict.fromkeys(detection_reasons)),
        metadata=metadata,
    )


def _is_likely_text(data: bytes) -> bool:
    """Quick check whether data is likely text-based (for extension-less files)."""
    if not data:
        return False
    sample = data[:4096]
    non_printable = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return non_printable / len(sample) < 0.1


async def analyze_heuristics(path: Path) -> ModuleResult:
    """Asynchronously run heuristic analysis on a file."""
    return await asyncio.to_thread(_analyze_sync, path)
