import asyncio
import math
import re
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.executable")

SUSPICIOUS_IMPORTS = {
    "CreateRemoteThread": ("Remote thread injection", 80),
    "VirtualAllocEx": ("Remote memory allocation", 75),
    "WriteProcessMemory": ("Write to foreign process memory", 75),
    "OpenProcess": ("Open foreign process", 50),
    "NtUnmapViewOfSection": ("Process hollowing technique", 85),
    "ZwUnmapViewOfSection": ("Process hollowing technique", 85),
    "SetWindowsHookEx": ("Global hook installation (keylogger risk)", 70),
    "GetAsyncKeyState": ("Keystate polling (keylogger risk)", 65),
    "CryptEncrypt": ("Encryption function", 30),
    "CryptDecrypt": ("Decryption function", 30),
    "InternetOpenUrl": ("URL access", 40),
    "WinExec": ("Command execution", 60),
    "ShellExecute": ("Shell execution", 50),
    "CreateService": ("Service creation (persistence)", 65),
    "RegSetValueEx": ("Registry modification", 45),
    "IsDebuggerPresent": ("Anti-debugging check", 55),
    "CheckRemoteDebuggerPresent": ("Anti-debugging check", 55),
    "NtSetInformationThread": ("Thread info manipulation (anti-debug)", 60),
    "GetTickCount": ("Timing check (sandbox evasion)", 35),
    "OutputDebugString": ("Debug output", 20),
    "FindWindow": ("Window enumeration", 25),
    "GetForegroundWindow": ("Foreground window detection (sandbox evasion)", 30),
    "DeleteFile": ("File deletion", 25),
    "MoveFileEx": ("File relocation (self-deletion risk)", 35),
    "SuspendThread": ("Thread suspension", 40),
    "TerminateProcess": ("Process termination", 35),
    "WSAStartup": ("Network initialization", 25),
    "connect": ("Network connection", 30),
    "send": ("Network data transmission", 30),
    "recv": ("Network data reception", 30),
    "HttpSendRequest": ("HTTP request", 35),
    "InternetReadFile": ("Internet file download", 40),
    "URLDownloadToFile": ("File download from URL", 55),
    "GetClipboardData": ("Clipboard access", 50),
    "SetClipboardData": ("Clipboard modification", 45),
    "CaptureScreenshot": ("Screen capture", 60),
    "BitBlt": ("Screen capture (BitBlt)", 40),
}

SUSPICIOUS_SECTION_NAMES = {
    ".aspack", ".adata", "ASPack", ".UPX0", ".UPX1",
    ".ndata", ".reloc1", ".themida", "execryptor",
}

URL_PATTERN = re.compile(r"https?://[^\s\x00-\x1f]{5,}", re.I)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


async def scan_executable(path: Path) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path)


def _scan_sync(path: Path) -> ModuleResult:
    try:
        import pefile
    except ImportError:
        return ModuleResult(
            module_name="executable",
            risk_score=0,
            error="pefile not installed",
        )

    try:
        pe = pefile.PE(str(path), fast_load=False)
    except pefile.PEFormatError:
        return _scan_elf_macho(path)
    except Exception as exc:
        return ModuleResult(
            module_name="executable",
            risk_score=0,
            error=str(exc),
        )

    detection_names = []
    detection_reasons = []
    scores = []
    metadata = {}

    try:
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            imports = []
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="replace") if entry.dll else ""
                for imp in entry.imports:
                    if imp.name:
                        func_name = imp.name.decode("utf-8", errors="replace")
                        imports.append(func_name)
                        if func_name in SUSPICIOUS_IMPORTS:
                            desc, score = SUSPICIOUS_IMPORTS[func_name]
                            scores.append(score)
                            detection_names.append(f"EXE:Import:{func_name}")
                            detection_reasons.append(f"Suspicious import: {func_name} — {desc}")
            metadata["imports"] = imports[:50]
    except Exception:
        pass

    try:
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            exports = []
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    exports.append(exp.name.decode("utf-8", errors="replace"))
            metadata["exports"] = exports[:50]
    except Exception:
        pass

    sections_info = []
    try:
        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
            data = section.get_data()
            entropy = _entropy(data)
            sections_info.append({"name": name, "entropy": round(entropy, 3), "size": len(data)})
            if entropy > 7.2:
                scores.append(50)
                detection_names.append(f"EXE:HighEntropy:{name}")
                detection_reasons.append(
                    f"Section '{name}' has high entropy ({entropy:.2f}) suggesting packing/encryption"
                )
            if name in SUSPICIOUS_SECTION_NAMES:
                scores.append(60)
                detection_names.append(f"EXE:SuspiciousSection:{name}")
                detection_reasons.append(f"Suspicious section name: {name}")
    except Exception:
        pass
    metadata["sections"] = sections_info

    try:
        raw_data = path.read_bytes()
        raw_text = raw_data.decode("latin-1", errors="replace")
        embedded_urls = URL_PATTERN.findall(raw_text)[:20]
        embedded_ips = IP_PATTERN.findall(raw_text)[:20]
        metadata["embedded_urls"] = embedded_urls
        metadata["embedded_ips"] = embedded_ips
        if embedded_urls:
            scores.append(35)
            detection_reasons.append(f"Found {len(embedded_urls)} embedded URL(s)")
    except Exception:
        pass

    try:
        is_signed = False
        if hasattr(pe, "DIRECTORY_ENTRY_SECURITY"):
            is_signed = True
        metadata["digitally_signed"] = is_signed
        if not is_signed:
            scores.append(15)
            detection_reasons.append("Executable is not digitally signed")
    except Exception:
        pass

    overall_entropy = 0.0
    try:
        raw_data = path.read_bytes()
        overall_entropy = _entropy(raw_data)
        metadata["overall_entropy"] = round(overall_entropy, 3)
        if overall_entropy > 7.5:
            scores.append(55)
            detection_names.append("EXE:HighOverallEntropy")
            detection_reasons.append(
                f"Overall binary entropy is high ({overall_entropy:.2f}), indicating packing"
            )
    except Exception:
        pass

    risk_score = min(100, max(scores, default=0))
    return ModuleResult(
        module_name="executable",
        risk_score=risk_score,
        detection_names=detection_names,
        detection_reasons=detection_reasons,
        metadata=metadata,
    )


def _scan_elf_macho(path: Path) -> ModuleResult:
    try:
        raw = path.read_bytes()
        raw_text = raw.decode("latin-1", errors="replace")
        scores = []
        detection_names = []
        detection_reasons = []

        embedded_urls = URL_PATTERN.findall(raw_text)[:20]
        embedded_ips = IP_PATTERN.findall(raw_text)[:20]

        if embedded_urls:
            scores.append(35)
            detection_reasons.append(f"Found {len(embedded_urls)} embedded URL(s)")

        entropy = _entropy(raw)
        metadata = {
            "format": "ELF/Mach-O",
            "overall_entropy": round(entropy, 3),
            "embedded_urls": embedded_urls,
            "embedded_ips": embedded_ips,
        }

        if entropy > 7.5:
            scores.append(55)
            detection_names.append("EXE:HighEntropy")
            detection_reasons.append(f"Binary entropy is high ({entropy:.2f}), suggesting packing")

        return ModuleResult(
            module_name="executable",
            risk_score=min(100, max(scores, default=0)),
            detection_names=detection_names,
            detection_reasons=detection_reasons,
            metadata=metadata,
        )
    except Exception as exc:
        return ModuleResult(
            module_name="executable",
            risk_score=0,
            error=str(exc),
        )


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy
