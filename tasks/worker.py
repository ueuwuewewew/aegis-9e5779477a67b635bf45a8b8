"""
Aegis Celery Worker Tasks
Offloads heavy CPU-bound malware scans (ClamAV, YARA, CAPA, etc.) from the Discord bot process.
"""
import asyncio
import base64
import os
from pathlib import Path
from celery import Celery

# Add parent directory to sys.path to resolve imports correctly when running as worker
import sys
sys.path.append(str(Path(__file__).parent.parent))

from config.settings import CELERY_BROKER_URL, CELERY_RESULT_BACKEND, TEMP_DIR, CLAMAV_HOST, CLAMAV_PORT, CLAMAV_ENABLED, CAPA_PATH, FLOSS_PATH, DIE_PATH, EXIFTOOL_PATH, MAX_ARCHIVE_DEPTH, MAX_ARCHIVE_SIZE_BYTES
from scanner.risk.engine import ModuleResult, calculate_verdict
from scanner.file.identifier import identify_file, FileIdentification
from scanner.hash.engine import compute_hashes
from scanner.clamav.scanner import scan_with_clamav
from scanner.yara.scanner import scan_with_yara
from scanner.signature.scanner import scan_with_signatures
from scanner.heuristic.analyzer import analyze_heuristics
from scanner.capa.scanner import scan_with_capa
from scanner.floss.scanner import scan_with_floss
from scanner.die.scanner import scan_with_die
from scanner.exif.scanner import scan_with_exiftool
from scanner.pdf.scanner import scan_pdf
from scanner.executable.scanner import scan_executable
from scanner.script.scanner import scan_script
from scanner.image.scanner import scan_image
from scanner.image.ocr import extract_text_from_image, scan_ocr_text
from scanner.archive.scanner import scan_archive
from scanner.office.scanner import scan_office
from scanner.ioc.extractor import extract_iocs

# Initialize Celery app
celery_app = Celery("aegis_tasks", broker=CELERY_BROKER_URL, backend=CELERY_RESULT_BACKEND)

# Ensure event loop exists on thread running Celery task
def _get_or_create_event_loop():
    try:
        return asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        return loop


@celery_app.task(name="tasks.worker.scan_file_bytes")
def scan_file_bytes_task(file_bytes_b64: str, filename: str) -> list[dict]:
    """Celery task to scan file bytes by running all requested scanners."""
    loop = _get_or_create_event_loop()
    return loop.run_until_complete(_scan_file_bytes_async(file_bytes_b64, filename))


async def _scan_file_bytes_async(file_bytes_b64: str, filename: str) -> list[dict]:
    # Decode the payload
    file_bytes = base64.b64decode(file_bytes_b64)
    suffix = Path(filename).suffix

    # Create temporary file
    temp_dir = Path(TEMP_DIR)
    temp_dir.mkdir(parents=True, exist_ok=True)

    # Use a secure temp file context
    import tempfile
    with tempfile.NamedTemporaryFile(dir=temp_dir, suffix=suffix, delete=False) as temp_file:
        temp_file.write(file_bytes)
        temp_path = Path(temp_file.name)

    try:
        # 1. Identify true file type
        # Use a large max size for worker as size enforcement was already checked on bot
        ident = await identify_file(temp_path, 100 * 1024 * 1024)
        if not ident.is_supported:
            return [{
                "module_name": "worker_identity",
                "risk_score": 0,
                "error": ident.rejection_reason or "Unsupported file type",
            }]

        hashes = await compute_hashes(temp_path)
        
        # 2. Build and run all scanning tasks
        tasks = []
        tasks.append(scan_with_clamav(temp_path, CLAMAV_HOST, CLAMAV_PORT, CLAMAV_ENABLED))
        tasks.append(scan_with_yara(temp_path, Path(__file__).parent.parent / "rules" / "yara"))
        tasks.append(scan_with_signatures(temp_path))
        tasks.append(analyze_heuristics(temp_path))
        tasks.append(extract_iocs(temp_path))

        ext = ident.extension.lower()
        is_exe = ext in {".exe", ".dll", ".sys", ".elf", ".so", ".dylib", ".apk", ".dex"} or "executable" in ident.detected_type.lower() or "PE" in ident.detected_type or "ELF" in ident.detected_type
        if is_exe:
            tasks.append(scan_executable(temp_path))
            tasks.append(scan_with_capa(temp_path, CAPA_PATH))
            tasks.append(scan_with_floss(temp_path, FLOSS_PATH))
            tasks.append(scan_with_die(temp_path, DIE_PATH))

        if ext in {".py", ".js", ".ps1", ".bat", ".cmd", ".sh", ".bash", ".lua", ".vbs", ".wsf"} or "script" in ident.detected_type.lower():
            tasks.append(scan_script(temp_path))

        if ext in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"} or "image" in (ident.mime_type or "").lower():
            tasks.append(scan_image(temp_path))
            tasks.append(scan_with_exiftool(temp_path, EXIFTOOL_PATH))
            tasks.append(_scan_image_with_ocr_on_worker(temp_path))

        if ext in {".pdf"} or "pdf" in (ident.mime_type or "").lower():
            tasks.append(scan_pdf(temp_path))
            tasks.append(scan_with_exiftool(temp_path, EXIFTOOL_PATH))

        if ext in {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".tar.gz", ".tar.bz2", ".xz"} or "archive" in ident.detected_type.lower():
            tasks.append(_scan_archive_on_worker(temp_path))

        if ext in {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp"}:
            tasks.append(scan_office(temp_path))
            tasks.append(scan_with_exiftool(temp_path, EXIFTOOL_PATH))

        # Run all scans concurrently on the worker node
        results = await asyncio.gather(*tasks, return_exceptions=False)

        # Serialize results to dictionaries
        serialized = []
        for r in results:
            if isinstance(r, ModuleResult):
                serialized.append({
                    "module_name": r.module_name,
                    "risk_score": r.risk_score,
                    "detection_names": r.detection_names,
                    "detection_reasons": r.detection_reasons,
                    "metadata": r.metadata,
                    "error": r.error,
                })
        return serialized

    finally:
        # Ensure temporary file is cleaned up from the worker disk
        try:
            os.unlink(temp_path)
        except Exception:
            pass


async def _scan_image_with_ocr_on_worker(path: Path) -> ModuleResult:
    text = await extract_text_from_image(path)
    if not text:
        return ModuleResult(module_name="ocr", risk_score=0, metadata={"status": "no_text_found"})
    score, names, reasons = scan_ocr_text(text)
    return ModuleResult(
        module_name="ocr", risk_score=score,
        detection_names=names, detection_reasons=reasons,
        metadata={"extracted_text": text[:500]},
    )


async def _scan_archive_on_worker(path: Path) -> ModuleResult:
    async def inner_scan(inner_path: Path, depth: int) -> ModuleResult:
        ident = await identify_file(inner_path, 100 * 1024 * 1024)
        if not ident.is_supported:
            return ModuleResult(module_name="archive_inner", risk_score=0)
        
        # Build tasks for nested files inside archive
        tasks = []
        tasks.append(scan_with_clamav(inner_path, CLAMAV_HOST, CLAMAV_PORT, CLAMAV_ENABLED))
        tasks.append(scan_with_yara(inner_path, Path(__file__).parent.parent / "rules" / "yara"))
        tasks.append(scan_with_signatures(inner_path))
        tasks.append(analyze_heuristics(inner_path))
        
        ext = ident.extension.lower()
        if ext in {".exe", ".dll", ".sys", ".elf", ".so", ".dylib", ".apk", ".dex"} or "executable" in ident.detected_type.lower():
            tasks.append(scan_executable(inner_path))
        if ext in {".py", ".js", ".ps1", ".bat", ".cmd", ".sh", ".bash", ".lua", ".vbs", ".wsf"} or "script" in ident.detected_type.lower():
            tasks.append(scan_script(inner_path))
        if ext in {".pdf"}:
            tasks.append(scan_pdf(inner_path))
        if ext in {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".docm", ".xlsm", ".pptm"}:
            tasks.append(scan_office(inner_path))

        results = await asyncio.gather(*tasks, return_exceptions=False)
        combined = calculate_verdict(results)
        return ModuleResult(
            module_name="archive_inner", risk_score=combined.risk_score,
            detection_names=combined.detection_names, detection_reasons=combined.detection_reasons,
        )

    return await scan_archive(
        path=path, max_depth=MAX_ARCHIVE_DEPTH,
        max_extracted_size=MAX_ARCHIVE_SIZE_BYTES,
        temp_dir=Path(TEMP_DIR), inner_scan_fn=inner_scan,
    )
