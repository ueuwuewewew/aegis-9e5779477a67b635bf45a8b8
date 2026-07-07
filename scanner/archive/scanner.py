import asyncio
import os
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.archive")

ARCHIVE_MAGIC = {
    b"\x50\x4b\x03\x04": "zip",
    b"\x52\x61\x72\x21\x1a\x07": "rar",
    b"\x37\x7a\xbc\xaf\x27\x1c": "7z",
    b"\x1f\x8b": "gz",
    b"\x75\x73\x74\x61\x72": "tar",
    b"\x42\x5a\x68": "bz2",
    b"\xfd\x37\x7a\x58\x5a\x00": "xz",
}


async def scan_archive(
    path: Path,
    max_depth: int,
    max_extracted_size: int,
    temp_dir: Path,
    inner_scan_fn,
    current_depth: int = 0,
) -> ModuleResult:
    return await asyncio.to_thread(
        _scan_sync_wrapper,
        path, max_depth, max_extracted_size, temp_dir, inner_scan_fn, current_depth
    )


def _scan_sync_wrapper(path, max_depth, max_extracted_size, temp_dir, inner_scan_fn, current_depth):
    import concurrent.futures
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(
            _scan_async(path, max_depth, max_extracted_size, temp_dir, inner_scan_fn, current_depth)
        )
    finally:
        loop.close()


async def _scan_async(
    path: Path,
    max_depth: int,
    max_extracted_size: int,
    temp_dir: Path,
    inner_scan_fn,
    current_depth: int,
) -> ModuleResult:
    if current_depth > max_depth:
        return ModuleResult(
            module_name="archive",
            risk_score=40,
            detection_names=["Archive:MaxDepthExceeded"],
            detection_reasons=[f"Archive nesting exceeds maximum depth ({max_depth})"],
        )

    archive_type = _detect_archive_type(path)
    if archive_type is None:
        return ModuleResult(
            module_name="archive",
            risk_score=0,
            error="Not a recognized archive format",
        )

    extract_dir = temp_dir / f"extract_{path.stem}_{current_depth}"
    extract_dir.mkdir(parents=True, exist_ok=True)

    detection_names = []
    detection_reasons = []
    scores = []
    extracted_count = 0
    total_extracted_size = 0

    try:
        is_password_protected = False

        if archive_type == "zip":
            try:
                with zipfile.ZipFile(path) as zf:
                    for info in zf.infolist():
                        if info.flag_bits & 0x1:
                            is_password_protected = True
                            break
                    if is_password_protected:
                        detection_names.append("Archive:PasswordProtected")
                        detection_reasons.append("Archive is password-protected (content cannot be scanned)")
                        scores.append(35)
                    else:
                        _check_zip_bomb(zf, max_extracted_size)
                        for info in zf.infolist():
                            _safe_extract_zip(zf, info, extract_dir)
                            extracted_count += 1
                            total_extracted_size += info.file_size
                            if total_extracted_size > max_extracted_size:
                                detection_names.append("Archive:SizeLimitExceeded")
                                detection_reasons.append("Extraction stopped: size limit reached")
                                scores.append(30)
                                break
            except zipfile.BadZipFile:
                return ModuleResult(
                    module_name="archive",
                    risk_score=20,
                    detection_names=["Archive:Corrupted"],
                    detection_reasons=["Archive appears to be corrupted"],
                )

        elif archive_type == "7z":
            try:
                import py7zr
                with py7zr.SevenZipFile(path, mode="r") as szf:
                    if szf.needs_password():
                        is_password_protected = True
                        detection_names.append("Archive:PasswordProtected")
                        detection_reasons.append("7-Zip archive is password-protected")
                        scores.append(35)
                    else:
                        szf.extractall(path=extract_dir)
                        # Count files in extract_dir
                        for p in extract_dir.rglob("*"):
                            if p.is_file():
                                extracted_count += 1
                                total_extracted_size += p.stat().st_size
            except Exception as exc:
                logger.warning("7z extraction failed: %s", exc)

        elif archive_type == "rar":
            try:
                import rarfile
                with rarfile.RarFile(path) as rf:
                    if rf.needs_password():
                        is_password_protected = True
                        detection_names.append("Archive:PasswordProtected")
                        detection_reasons.append("RAR archive is password-protected")
                        scores.append(35)
                    else:
                        rf.extractall(path=extract_dir)
                        for p in extract_dir.rglob("*"):
                            if p.is_file():
                                extracted_count += 1
                                total_extracted_size += p.stat().st_size
            except Exception as exc:
                logger.warning("RAR extraction failed: %s", exc)

        elif archive_type in ("gz", "tar", "bz2", "xz"):
            try:
                import tarfile
                if tarfile.is_tarfile(str(path)):
                    with tarfile.open(path) as tf:
                        members = tf.getmembers()
                        for member in members:
                            if ".." in member.name or member.name.startswith("/"):
                                detection_names.append("Archive:PathTraversal")
                                detection_reasons.append(f"Path traversal detected in archive: {member.name}")
                                scores.append(75)
                                continue
                            tf.extract(member, extract_dir)
                            extracted_count += 1
                            if member.isfile():
                                total_extracted_size += member.size
                else:
                    # Decompress single file (raw gz, bz2, or xz)
                    dest_filename = path.stem
                    dest_file = extract_dir / dest_filename
                    if archive_type == "gz":
                        import gzip
                        with gzip.open(path, "rb") as f_in, open(dest_file, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out)
                            extracted_count += 1
                            total_extracted_size += dest_file.stat().st_size
                    elif archive_type == "bz2":
                        import bz2
                        with bz2.open(path, "rb") as f_in, open(dest_file, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out)
                            extracted_count += 1
                            total_extracted_size += dest_file.stat().st_size
                    elif archive_type == "xz":
                        import lzma
                        with lzma.open(path, "rb") as f_in, open(dest_file, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out)
                            extracted_count += 1
                            total_extracted_size += dest_file.stat().st_size
            except Exception as exc:
                logger.warning("Extraction failed for %s: %s", archive_type, exc)

        child_results = []
        for entry in extract_dir.rglob("*"):
            if entry.is_file():
                child_result = await inner_scan_fn(entry, current_depth + 1)
                if child_result:
                    child_results.append(child_result)

        for cr in child_results:
            scores.append(cr.risk_score)
            detection_names.extend(cr.detection_names)
            detection_reasons.extend(cr.detection_reasons)

        if extracted_count == 0 and not is_password_protected:
            scores.append(0)

    finally:
        try:
            shutil.rmtree(extract_dir, ignore_errors=True)
        except Exception:
            pass

    risk_score = min(100, max(scores, default=0))
    return ModuleResult(
        module_name="archive",
        risk_score=risk_score,
        detection_names=list(dict.fromkeys(detection_names)),
        detection_reasons=list(dict.fromkeys(detection_reasons)),
        metadata={
            "archive_type": archive_type,
            "depth": current_depth,
            "extracted_count": extracted_count,
            "total_extracted_size": total_extracted_size,
        },
    )


def _detect_archive_type(path: Path) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            header = fh.read(16)
        for sig, atype in ARCHIVE_MAGIC.items():
            if header.startswith(sig):
                return atype
        ext = path.suffix.lower()
        mapping = {
            ".zip": "zip", ".rar": "rar", ".7z": "7z",
            ".gz": "gz", ".tgz": "gz", ".tar.gz": "gz",
            ".tar": "tar",
            ".bz2": "bz2", ".tbz2": "bz2", ".tar.bz2": "bz2",
            ".xz": "xz", ".txz": "xz", ".tar.xz": "xz",
        }
        return mapping.get(ext)
    except Exception:
        return None


def _check_zip_bomb(zf: zipfile.ZipFile, max_size: int) -> None:
    total = sum(i.file_size for i in zf.infolist())
    if total > max_size * 10:
        raise ValueError(f"Potential zip bomb: uncompressed size {total} bytes")


def _safe_extract_zip(zf: zipfile.ZipFile, member: zipfile.ZipInfo, dest: Path) -> None:
    member_path = Path(member.filename)
    parts = member_path.parts
    safe_parts = [p for p in parts if p not in ("..", ".") and not p.startswith("/")]
    if not safe_parts:
        return
    target = dest.joinpath(*safe_parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not member.filename.endswith("/"):
        with zf.open(member) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
