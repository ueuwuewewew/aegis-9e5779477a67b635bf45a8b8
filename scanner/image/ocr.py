import asyncio
import re
from pathlib import Path
from typing import Optional

from utils.logging_setup import get_logger

logger = get_logger("scanner.image.ocr")

SCAM_OCR_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r"free\s+nitro|discord\s+nitro\s+free", re.I), "Free Nitro offer in image", 70),
    (re.compile(r"your\s+account\s+(?:has been|will be)\s+(?:ban|sus|delet)", re.I), "Account threat in image", 65),
    (re.compile(r"send\s+\d+\s*(?:btc|bitcoin|eth|ethereum)", re.I), "Crypto scam in image", 80),
    (re.compile(r"(?:click|tap|scan)\s+(?:here|below|qr)\s+to\s+(?:verify|login|claim)", re.I), "Phishing CTA in image", 70),
    (re.compile(r"password|username|email", re.I), "Credential field in image", 30),
    (re.compile(r"(?:free|win|won|gift|reward)\s+\$[\d,]+", re.I), "Prize scam in image", 65),
    (re.compile(r"discord\.(?:gift|gg)/\S+", re.I), "Discord gift link in image text", 75),
    (re.compile(r"(?:double|triple).*(?:bitcoin|crypto|btc)", re.I), "Crypto doubling scam in image", 85),
    (re.compile(r"investment.*(?:returns?|profit|roi)", re.I), "Investment scam in image", 65),
]


async def extract_text_from_image(path: Path) -> Optional[str]:
    return await asyncio.to_thread(_ocr_sync, path)


def _ocr_sync(path: Path) -> Optional[str]:
    text = _try_pytesseract(path)
    if text:
        return text
    return _try_easyocr(path)


def _try_pytesseract(path: Path) -> Optional[str]:
    try:
        from PIL import Image
        import pytesseract
        img = Image.open(path)
        text = pytesseract.image_to_string(img, timeout=15)
        return text.strip() if text and text.strip() else None
    except ImportError:
        return None
    except Exception as exc:
        logger.debug("pytesseract failed: %s", exc)
        return None


def _try_easyocr(path: Path) -> Optional[str]:
    try:
        import easyocr
        reader = easyocr.Reader(["en"], gpu=False, verbose=False)
        results = reader.readtext(str(path), detail=0)
        return " ".join(results).strip() if results else None
    except ImportError:
        return None
    except Exception as exc:
        logger.debug("easyocr failed: %s", exc)
        return None


def scan_ocr_text(text: str) -> tuple[int, list[str], list[str]]:
    if not text:
        return 0, [], []
    detection_names = []
    detection_reasons = []
    max_score = 0
    seen = set()
    for pattern, description, score in SCAM_OCR_PATTERNS:
        if pattern.search(text) and description not in seen:
            seen.add(description)
            max_score = max(max_score, score)
            detection_names.append(f"OCR:{description.replace(' ', '_')}")
            detection_reasons.append(f"OCR detected: {description}")
    return max_score, detection_names, detection_reasons
