import asyncio
import io
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.image")

SUSPICIOUS_EXIF_GPS_KEYS = {"GPS GPSLatitude", "GPS GPSLongitude", "GPS GPSAltitude"}


async def scan_image(path: Path, url_scan_fn=None) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path, url_scan_fn)


def _scan_sync(path: Path, url_scan_fn=None) -> ModuleResult:
    try:
        from PIL import Image
        import exifread
    except ImportError as exc:
        return ModuleResult(
            module_name="image",
            risk_score=0,
            error=f"Missing dependency: {exc}",
        )

    detection_names = []
    detection_reasons = []
    scores = []
    metadata = {}
    qr_urls = []

    try:
        img = Image.open(path)
        metadata["format"] = img.format
        metadata["mode"] = img.mode
        metadata["size"] = img.size
        img.verify()
    except Exception as exc:
        return ModuleResult(
            module_name="image",
            risk_score=15,
            detection_names=["Image:Corrupted"],
            detection_reasons=[f"Image appears corrupted or malformed: {exc}"],
        )

    try:
        img = Image.open(path)
        if img.format in ("JPEG", "TIFF"):
            exif_data = img._getexif() or {}
            if exif_data:
                metadata["has_exif"] = True
        with open(path, "rb") as fh:
            tags = exifread.process_file(fh, stop_tag="UNDEF", details=False)
            gps_keys = [k for k in tags if "GPS" in k]
            if gps_keys:
                detection_names.append("Image:GPSMetadata")
                detection_reasons.append("Image contains GPS location metadata")
                scores.append(15)
            metadata["exif_fields"] = len(tags)
    except Exception:
        pass

    try:
        qr_results = _decode_qr(path)
        for qr_text in qr_results:
            metadata.setdefault("qr_codes", []).append(qr_text[:200])
            if qr_text.startswith(("http://", "https://")):
                qr_urls.append(qr_text)
                detection_names.append("Image:QRCodeURL")
                detection_reasons.append(f"QR code contains URL: {qr_text[:80]}")
                scores.append(30)
            else:
                detection_names.append("Image:QRCodeData")
                detection_reasons.append(f"QR code data found: {qr_text[:80]}")
                scores.append(10)
    except Exception as exc:
        logger.debug("QR decode error: %s", exc)

    try:
        raw = path.read_bytes()
        anomaly_score = _check_embedded_data(raw, path)
        if anomaly_score > 0:
            scores.append(anomaly_score)
            detection_names.append("Image:EmbeddedData")
            detection_reasons.append("Possible data embedded in image file (steganography indicator)")
    except Exception:
        pass

    risk_score = min(100, max(scores, default=0))
    return ModuleResult(
        module_name="image",
        risk_score=risk_score,
        detection_names=detection_names,
        detection_reasons=detection_reasons,
        metadata={**metadata, "qr_urls": qr_urls},
    )


def _decode_qr(path: Path) -> list[str]:
    results = []
    try:
        import zxingcpp
        from PIL import Image
        img = Image.open(path)
        barcodes = zxingcpp.read_barcodes(img)
        for b in barcodes:
            if b.text:
                results.append(b.text)
        return results
    except ImportError:
        pass

    try:
        from pyzbar.pyzbar import decode as pyzbar_decode
        from PIL import Image
        img = Image.open(path)
        for obj in pyzbar_decode(img):
            try:
                results.append(obj.data.decode("utf-8", errors="replace"))
            except Exception:
                pass
    except ImportError:
        pass

    return results


def _check_embedded_data(raw: bytes, path: Path) -> int:
    try:
        from PIL import Image
        import io as _io
        img = Image.open(_io.BytesIO(raw))
        img.load()
        format_sig_end = _get_format_end(raw, img.format or "")
        if format_sig_end and len(raw) > format_sig_end + 256:
            return 40
    except Exception:
        pass
    return 0


def _get_format_end(raw: bytes, fmt: str) -> Optional[int]:
    if fmt == "JPEG":
        idx = raw.rfind(b"\xff\xd9")
        return idx + 2 if idx != -1 else None
    if fmt == "PNG":
        idx = raw.rfind(b"IEND\xaeB`\x82")
        return idx + 8 if idx != -1 else None
    return None
