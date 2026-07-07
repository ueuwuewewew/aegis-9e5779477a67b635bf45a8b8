"""
Aegis PDF Scanner
Detects malicious patterns in PDF documents.
"""
import asyncio
import re
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.pdf")

PDF_SUSPICIOUS_KEYWORDS: dict[str, tuple[str, int]] = {
    "/JS":              ("JavaScript in PDF", 70),
    "/JavaScript":      ("JavaScript in PDF", 70),
    "/AA":              ("Additional Action (auto-trigger) in PDF", 65),
    "/OpenAction":      ("Auto-open action in PDF", 65),
    "/AcroForm":        ("AcroForm present", 20),
    "/JBIG2Decode":     ("JBIG2 decode filter (exploit risk)", 55),
    "/RichMedia":       ("Rich media embedding", 35),
    "/Launch":          ("Launch action in PDF", 85),
    "/EmbeddedFile":    ("Embedded file in PDF", 45),
    "/XFA":             ("XFA form in PDF", 30),
    "/URI":             ("URI action in PDF", 30),
    "/SubmitForm":      ("Form submission action", 45),
    "/ImportData":      ("Data import action", 50),
    "/ObjStm":          ("Object stream (common obfuscation)", 25),
    "/XRef":            ("Cross-reference stream", 10),
    "/Encrypt":         ("Encrypted PDF — content cannot be fully inspected", 30),
    "/Annot":           ("Annotation (possible click-hijack)", 10),
    "/GoTo":            ("GoTo navigation action", 10),
    "/GoToR":           ("Remote GoTo action (external file reference)", 35),
    "/GoToE":           ("Embedded GoTo action", 30),
    "/Hide":            ("Hide action", 20),
    "/Rendition":       ("Rendition action (media)", 25),
    "/Sound":           ("Sound action", 15),
    "/Movie":           ("Movie action", 15),
}

# JavaScript obfuscation patterns
OBFUSCATED_JS_PATTERNS: list[re.Pattern] = [
    re.compile(r'eval\s*\(', re.I),
    re.compile(r'unescape\s*\(', re.I),
    re.compile(r'String\.fromCharCode\s*\(', re.I),
    re.compile(r'\\u[0-9a-f]{4}', re.I),
    re.compile(r'\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){4,}', re.I),
    re.compile(r'document\.write\s*\(', re.I),
    re.compile(r'window\.location\s*=', re.I),
    re.compile(r'ActiveXObject\s*\(', re.I),
    re.compile(r'new\s+ActiveX', re.I),
    re.compile(r'app\.(?:launchURL|alert|response|addAnnot)', re.I),
    re.compile(r'this\.(?:exportDataObject|syncAnnotScan)', re.I),
    re.compile(r'util\.printd\s*\(', re.I),
]

URL_PATTERN = re.compile(r'https?://[^\s\)<>\"\']+')
STREAM_PATTERN = re.compile(rb'stream\b')
OBJ_PATTERN = re.compile(rb'\d+ \d+ obj')


async def scan_pdf(path: Path) -> ModuleResult:
    """Asynchronously scan a PDF file for malicious patterns."""
    return await asyncio.to_thread(_scan_sync, path)


def _scan_sync(path: Path) -> ModuleResult:
    """Synchronous PDF analysis implementation."""
    try:
        with open(path, "rb") as fh:
            raw_content = fh.read()

        # Decode for keyword search (use latin-1 to preserve all bytes)
        text = raw_content.decode("latin-1", errors="replace")

        detection_names: list[str] = []
        detection_reasons: list[str] = []
        max_score = 0
        keyword_counts: dict[str, int] = {}

        # 1. Keyword scanning
        for keyword, (description, score) in PDF_SUSPICIOUS_KEYWORDS.items():
            count = text.count(keyword)
            if count > 0:
                keyword_counts[keyword] = count
                max_score = max(max_score, score)
                detection_names.append(f"PDF:{keyword.lstrip('/')}")
                detection_reasons.append(f"{description} (found {count}x)")

        # 2. JavaScript obfuscation detection
        js_obfuscated = _detect_obfuscated_js(text)
        obf_patterns = []
        for p in OBFUSCATED_JS_PATTERNS:
            if p.search(text):
                obf_patterns.append(p.pattern[:30])
        if js_obfuscated:
            max_score = max(max_score, 75)
            detection_names.append("PDF:ObfuscatedJS")
            detection_reasons.append(
                f"Obfuscated JavaScript detected in PDF ({len(obf_patterns)} pattern(s))"
            )

        # 3. URL extraction
        embedded_urls = list(set(URL_PATTERN.findall(text)))[:30]

        # 4. Structure analysis
        stream_count = len(STREAM_PATTERN.findall(raw_content))
        obj_count = len(OBJ_PATTERN.findall(raw_content))

        # Very high stream/object ratio can indicate obfuscation
        if obj_count > 0 and stream_count / max(obj_count, 1) > 0.8 and obj_count > 20:
            max_score = max(max_score, 30)
            detection_names.append("PDF:HighStreamRatio")
            detection_reasons.append(
                f"High stream/object ratio ({stream_count}/{obj_count}) — possible obfuscation"
            )

        # 5. Auto-execution check
        auto_exec_count = keyword_counts.get("/OpenAction", 0) + keyword_counts.get("/AA", 0)
        if auto_exec_count > 0 and keyword_counts.get("/JS", 0) + keyword_counts.get("/JavaScript", 0) > 0:
            max_score = max(max_score, 80)
            detection_names.append("PDF:AutoExecuteJS")
            detection_reasons.append("PDF auto-executes JavaScript on open — common exploit delivery method")

        # 6. Launch action severity boost
        if keyword_counts.get("/Launch", 0) > 0:
            max_score = max(max_score, 85)

        # 7. Encryption check
        is_encrypted = keyword_counts.get("/Encrypt", 0) > 0

        return ModuleResult(
            module_name="pdf",
            risk_score=min(100, max_score),
            detection_names=list(dict.fromkeys(detection_names)),
            detection_reasons=list(dict.fromkeys(detection_reasons)),
            metadata={
                "keyword_counts": keyword_counts,
                "embedded_urls": embedded_urls[:20],
                "obfuscated_js": js_obfuscated,
                "obf_patterns": obf_patterns[:5],
                "stream_count": stream_count,
                "obj_count": obj_count,
                "is_encrypted": is_encrypted,
            },
        )

    except Exception as exc:
        logger.warning("PDF scan failed: %s", exc)
        return ModuleResult(
            module_name="pdf",
            risk_score=0,
            error=str(exc),
        )


def _detect_obfuscated_js(text: str) -> bool:
    """Detect obfuscated JavaScript patterns in the PDF text."""
    return any(p.search(text) for p in OBFUSCATED_JS_PATTERNS)
