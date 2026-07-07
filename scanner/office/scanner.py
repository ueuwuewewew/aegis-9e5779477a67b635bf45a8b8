import asyncio
import re
import zipfile
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.office")

OFFICE_EXTENSIONS = {
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xltm",
    ".odt", ".ods", ".odp",
}

VBA_SUSPICIOUS_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r"Shell\s*\(|Shell\s+\"", re.I), "VBA Shell execution", 75),
    (re.compile(r"WScript\.Shell|CreateObject.*Shell", re.I), "WScript Shell creation", 75),
    (re.compile(r"powershell|cmd\.exe", re.I), "PowerShell/CMD invocation", 70),
    (re.compile(r"URLDownloadToFile|XMLHTTP|WinHttp", re.I), "File download via VBA", 80),
    (re.compile(r"AutoOpen|AutoExec|Document_Open|Workbook_Open|Auto_Open", re.I), "Auto-run macro", 60),
    (re.compile(r"environ\s*\(|environ\$\s*\(", re.I), "Environment variable access", 35),
    (re.compile(r"Chr\s*\(\s*\d+\s*\)\s*&\s*Chr\s*\(", re.I), "Char obfuscation in VBA", 65),
    (re.compile(r"Base64|FromBase64String|b64decode", re.I), "Base64 in macro", 55),
    (re.compile(r"mshta|wscript|cscript|regsvr32|rundll32", re.I), "Living-off-the-land binary reference", 80),
    (re.compile(r"GetObject\s*\(|CallByName\s*\(", re.I), "Dynamic object creation", 50),
    (re.compile(r"\\AppData\\|\\Temp\\|\\Windows\\System32\\", re.I), "Sensitive path reference", 40),
    (re.compile(r"Kill\s+\"|Kill\s+'", re.I), "File deletion in macro", 55),
    (re.compile(r"Declare\s+(?:Function|Sub)\s+\w+\s+Lib", re.I), "DLL import in macro", 60),
    (re.compile(r"CreateObject\s*\(\s*[\"']Scripting\.", re.I), "FileSystem object creation", 45),
    (re.compile(r"CreateObject\s*\(\s*[\"']ADODB", re.I), "Database object access via macro", 40),
]

EXTERNAL_LINK_PATTERN = re.compile(r'Target="(https?://[^"]+)"', re.I)
EMBEDDED_FILE_PATTERN = re.compile(r'<(?:Object|oleObject)[^>]+Type="[^"]*OLE[^"]*"', re.I)


async def scan_office(path: Path) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path)


def _scan_sync(path: Path) -> ModuleResult:
    ext = path.suffix.lower()
    if ext not in OFFICE_EXTENSIONS:
        return ModuleResult(module_name="office", risk_score=0, metadata={"status": "not_office_file"})

    detection_names = []
    detection_reasons = []
    scores = []
    metadata = {"format": ext, "has_macros": False, "external_links": [], "embedded_objects": []}

    if _is_ooxml(path):
        _scan_ooxml(path, detection_names, detection_reasons, scores, metadata)
    elif _is_ole(path):
        _scan_ole(path, detection_names, detection_reasons, scores, metadata)
    else:
        return ModuleResult(module_name="office", risk_score=0, metadata={"status": "unrecognized_format"})

    return ModuleResult(
        module_name="office",
        risk_score=min(100, max(scores, default=0)),
        detection_names=list(dict.fromkeys(detection_names)),
        detection_reasons=list(dict.fromkeys(detection_reasons)),
        metadata=metadata,
    )


def _is_ooxml(path: Path) -> bool:
    try:
        return zipfile.is_zipfile(path)
    except Exception:
        return False


def _is_ole(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            header = fh.read(8)
        return header == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    except Exception:
        return False


def _scan_ooxml(path, detection_names, detection_reasons, scores, metadata) -> None:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()

            # Only vbaProject.bin is an actual VBA macro container — avoid false positives
            # from other .bin entries (e.g., theme data, charts, media)
            macro_parts = [n for n in names if "vbaProject" in n and n.endswith(".bin")]
            if macro_parts:
                metadata["has_macros"] = True
                scores.append(40)  # Macros alone are suspicious but not malicious
                detection_names.append("Office:VBAMacros")
                detection_reasons.append("Office document contains VBA macro(s)")
                for part in macro_parts:
                    try:
                        vba_data = zf.read(part)
                        vba_text = vba_data.decode("latin-1", errors="replace")
                        _check_vba_content(vba_text, detection_names, detection_reasons, scores)
                    except Exception:
                        pass

            for name in names:
                if "relationship" in name.lower() or name.endswith(".rels"):
                    try:
                        rel_data = zf.read(name).decode("utf-8", errors="replace")
                        links = EXTERNAL_LINK_PATTERN.findall(rel_data)
                        metadata["external_links"].extend(links[:10])
                        if links:
                            scores.append(30)
                            detection_names.append("Office:ExternalLinks")
                            detection_reasons.append(f"Document contains {len(links)} external link(s)")
                    except Exception:
                        pass

                if name.endswith(".xml"):
                    try:
                        xml_data = zf.read(name).decode("utf-8", errors="replace")
                        if EMBEDDED_FILE_PATTERN.search(xml_data):
                            metadata["embedded_objects"].append(name)
                            scores.append(45)
                            detection_names.append("Office:EmbeddedObject")
                            detection_reasons.append("Office document contains embedded OLE object")
                    except Exception:
                        pass

            hidden_sheets = [n for n in names if "sheet" in n.lower() and "veryHidden" in _try_read_text(zf, n)]
            if hidden_sheets:
                scores.append(30)
                detection_names.append("Office:HiddenSheet")
                detection_reasons.append("Workbook contains hidden sheet(s)")

    except Exception as exc:
        logger.debug("OOXML scan error: %s", exc)


def _scan_ole(path, detection_names, detection_reasons, scores, metadata) -> None:
    try:
        import olefile
        if not olefile.isOleFile(path):
            return
        ole = olefile.OleFileIO(path)
        streams = ole.listdir()
        stream_names = ["/".join(s) for s in streams]

        vba_streams = [s for s in stream_names if "vba" in s.lower() or "macro" in s.lower()]
        if vba_streams:
            metadata["has_macros"] = True
            scores.append(60)
            detection_names.append("Office:VBAMacros")
            detection_reasons.append("OLE document contains VBA macros")

        dde_pattern = re.compile(r"DDEAUTO|DDE\s+", re.I)
        for stream in streams:
            try:
                data = ole.openstream(stream).read().decode("latin-1", errors="replace")
                if dde_pattern.search(data):
                    scores.append(70)
                    detection_names.append("Office:DDEInjection")
                    detection_reasons.append("DDE injection pattern found in OLE stream")
                _check_vba_content(data, detection_names, detection_reasons, scores)
            except Exception:
                pass

        ole.close()
    except ImportError:
        logger.debug("olefile not installed — OLE scanning skipped")
    except Exception as exc:
        logger.debug("OLE scan error: %s", exc)


def _check_vba_content(text: str, detection_names, detection_reasons, scores) -> None:
    seen = set()
    for pattern, description, score in VBA_SUSPICIOUS_PATTERNS:
        if pattern.search(text) and description not in seen:
            seen.add(description)
            scores.append(score)
            detection_names.append(f"VBA:{description.replace(' ', '_')}")
            detection_reasons.append(f"Suspicious VBA macro pattern: {description}")


def _try_read_text(zf: zipfile.ZipFile, name: str) -> str:
    try:
        return zf.read(name).decode("utf-8", errors="replace")
    except Exception:
        return ""
