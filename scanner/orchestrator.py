import asyncio
import base64
import time
from pathlib import Path
from typing import Optional

import aiohttp
import aiofiles

from scanner.risk.engine import ModuleResult, RiskReport, Verdict, calculate_verdict
from scanner.hash.engine import compute_hashes, hash_string
from scanner.file.identifier import identify_file, FileIdentification
from scanner.clamav.scanner import scan_with_clamav
from scanner.yara.scanner import scan_with_yara
from scanner.signature.scanner import scan_with_signatures
from scanner.heuristic.analyzer import analyze_heuristics
from scanner.reputation.engine import assess_file_reputation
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
from scanner.url.scanner import scan_url, url_hash
from scanner.url.domain_intel import lookup_domain_intel, assess_domain_age_risk
from scanner.message.scanner import scan_message
from scanner.office.scanner import scan_office
from scanner.ioc.extractor import extract_iocs
from scanner.fuzzy.hasher import compute_fuzzy_hash, find_similar_in_db
from intelligence.local_db import is_malware_hash, is_token_grabber_hash, is_whitelisted_hash, is_phishing_domain, is_scam_domain
from utils.logging_setup import get_logger
import config.settings as settings

logger = get_logger("scanner.orchestrator")

ARCHIVE_EXTENSIONS = settings.SUPPORTED_ARCHIVE_EXTENSIONS
EXECUTABLE_EXTENSIONS = settings.SUPPORTED_EXECUTABLE_EXTENSIONS
SCRIPT_EXTENSIONS = settings.SUPPORTED_SCRIPT_EXTENSIONS
IMAGE_EXTENSIONS = settings.SUPPORTED_IMAGE_EXTENSIONS
PDF_EXTENSIONS = settings.SUPPORTED_PDF_EXTENSIONS
OFFICE_EXTENSIONS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp"}


class ScanOrchestrator:
    def __init__(self, repository, cache, temp_storage) -> None:
        self._repo = repository
        self._cache = cache
        self._temp = temp_storage
        self._semaphore = asyncio.Semaphore(settings.MAX_SCAN_WORKERS)

    async def scan_file_bytes(
        self,
        data: bytes,
        filename: str,
        guild_id: Optional[str] = None,
        channel_id: Optional[str] = None,
        user_id: Optional[str] = None,
        max_file_size: Optional[int] = None,
    ) -> tuple[RiskReport, str]:
        async with self._semaphore:
            start = time.monotonic()
            effective_max = max_file_size or settings.MAX_FILE_SIZE_BYTES
            async with self._temp.temp_file(suffix=Path(filename).suffix) as path:
                async with aiofiles.open(path, "wb") as fh:
                    await fh.write(data)
                report, scan_id = await self._scan_file_path(
                    path, filename, guild_id, channel_id, user_id, effective_max, start
                )
            return report, scan_id

    async def scan_file_url(
        self,
        url: str,
        filename: str,
        guild_id: Optional[str] = None,
        channel_id: Optional[str] = None,
        user_id: Optional[str] = None,
        max_file_size: Optional[int] = None,
    ) -> tuple[RiskReport, str]:
        async with self._semaphore:
            start = time.monotonic()
            effective_max = max_file_size or settings.MAX_FILE_SIZE_BYTES
            async with self._temp.temp_file(suffix=Path(filename).suffix) as path:
                try:
                    async with aiohttp.ClientSession() as session:
                        async with session.get(
                            url,
                            timeout=aiohttp.ClientTimeout(total=60),
                            headers={"User-Agent": "Aegis/1.0 Discord Security Scanner"},
                        ) as resp:
                            resp.raise_for_status()
                            total = 0
                            async with aiofiles.open(path, "wb") as fh:
                                async for chunk in resp.content.iter_chunked(65536):
                                    total += len(chunk)
                                    if total > effective_max:
                                        raise ValueError(f"File exceeds size limit ({effective_max} bytes)")
                                    await fh.write(chunk)
                except Exception as exc:
                    logger.warning("Failed to download file from %s: %s", url, exc)
                    return self._error_report(str(exc)), ""

                report, scan_id = await self._scan_file_path(
                    path, filename, guild_id, channel_id, user_id, effective_max, start
                )
            return report, scan_id

    async def _scan_file_path(
        self,
        path: Path,
        filename: str,
        guild_id: Optional[str],
        channel_id: Optional[str],
        user_id: Optional[str],
        max_file_size: int,
        start: float,
    ) -> tuple[RiskReport, str]:
        ident = await identify_file(path, max_file_size)
        if not ident.is_supported:
            reason = ident.rejection_reason or "Unsupported file"
            return RiskReport(
                verdict=Verdict.SAFE,
                risk_score=0,
                detection_names=[],
                detection_reasons=[reason],
                modules_used=[],
                recommendations=["File was not scanned: " + reason],
                module_results=[],
                confidence_score=100,
            ), ""

        hashes = await compute_hashes(path)

        if is_whitelisted_hash(hashes.sha256) or self._repo.is_hash_whitelisted(hashes.sha256, guild_id):
            return RiskReport(
                verdict=Verdict.SAFE,
                risk_score=0,
                detection_names=[],
                detection_reasons=["SHA256 is on the whitelist"],
                modules_used=["hash_whitelist"],
                recommendations=["File is whitelisted — no threats detected."],
                module_results=[],
                confidence_score=100,
            ), ""

        local_intel_result = self._check_local_intelligence(hashes.sha256)
        if local_intel_result:
            return local_intel_result, ""

        cached = await self._cache.get(hashes.sha256)
        if cached:
            logger.info("Cache hit for SHA256 %s", hashes.sha256)
            scan_id = self._repo.save_scan_result(
                target_type="file", target_ref=hashes.sha256,
                verdict=cached["verdict"], risk_score=cached["risk_score"],
                detection_names=cached["detection_names"], detection_reasons=cached["detection_reasons"],
                modules_used=cached["modules_used"], recommendations=cached["recommendations"],
                scan_duration=0.0, raw_report=cached,
                guild_id=guild_id, channel_id=channel_id, user_id=user_id,
            )
            return RiskReport(
                verdict=Verdict(cached["verdict"]), risk_score=cached["risk_score"],
                detection_names=cached["detection_names"], detection_reasons=cached["detection_reasons"],
                modules_used=cached["modules_used"], recommendations=cached["recommendations"],
                module_results=[],
                confidence_score=cached.get("confidence_score", 100),
            ), scan_id

        db_cached = self._repo.get_cached_scan_by_sha256(hashes.sha256)
        if db_cached:
            import json
            logger.info("DB cache hit for SHA256 %s", hashes.sha256)
            report_data = {
                "verdict": db_cached["verdict"], "risk_score": db_cached["risk_score"],
                "detection_names": json.loads(db_cached["detection_names"]),
                "detection_reasons": json.loads(db_cached["detection_reasons"]),
                "modules_used": json.loads(db_cached["modules_used"]),
                "recommendations": json.loads(db_cached["recommendations"]),
            }
            raw_rep = json.loads(db_cached.get("raw_report", "{}"))
            conf_score = raw_rep.get("confidence_score", 100)
            report_data["confidence_score"] = conf_score
            await self._cache.set(hashes.sha256, report_data)
            return RiskReport(
                verdict=Verdict(report_data["verdict"]), risk_score=report_data["risk_score"],
                detection_names=report_data["detection_names"], detection_reasons=report_data["detection_reasons"],
                modules_used=report_data["modules_used"], recommendations=report_data["recommendations"],
                module_results=[],
                confidence_score=conf_score,
            ), db_cached["scan_id"]

        fuzzy_hash = await compute_fuzzy_hash(path)
        self._repo.upsert_file(
            sha256=hashes.sha256, sha1=hashes.sha1, md5=hashes.md5,
            filename=filename, file_size=ident.file_size, mime_type=ident.mime_type,
            file_type=ident.detected_type, magic_bytes=ident.magic_type or "",
            fuzzy_hash=fuzzy_hash,
        )

        module_results = []

        if settings.CELERY_ENABLED:
            logger.info("Routing file scan to Celery worker for %s", filename)
            try:
                async with aiofiles.open(path, "rb") as fh:
                    file_bytes = await fh.read()
                file_bytes_b64 = base64.b64encode(file_bytes).decode("utf-8")
                
                from tasks.worker import scan_file_bytes_task
                
                task = scan_file_bytes_task.delay(file_bytes_b64, filename)
                
                start_task = time.monotonic()
                timeout = settings.SCAN_TIMEOUT
                delay = 0.5
                while not task.ready():
                    if time.monotonic() - start_task > timeout:
                        task.revoke(terminate=True)
                        raise asyncio.TimeoutError("Celery scan task timed out")
                    await asyncio.sleep(delay)
                
                serialized_results = task.result
                if not serialized_results:
                    raise ValueError("Celery task returned empty results")
                
                for d in serialized_results:
                    module_results.append(ModuleResult(
                        module_name=d["module_name"],
                        risk_score=d["risk_score"],
                        detection_names=d.get("detection_names", []),
                        detection_reasons=d.get("detection_reasons", []),
                        metadata=d.get("metadata", {}),
                        error=d.get("error"),
                    ))
                
                rep_res = await assess_file_reputation(path, hashes.sha256, filename, ident.extension.lower(), self._repo, guild_id)
                module_results.append(rep_res)
                
            except Exception as exc:
                logger.error("Celery scan failed, falling back to local: %s", exc)
                module_tasks = await self._build_module_tasks(path, ident, filename, hashes.sha256, guild_id)
                module_results = await asyncio.gather(*module_tasks, return_exceptions=False)
        else:
            module_tasks = await self._build_module_tasks(path, ident, filename, hashes.sha256, guild_id)
            module_results = await asyncio.gather(*module_tasks, return_exceptions=False)

        fuzzy_similar = []
        if fuzzy_hash:
            fuzzy_similar = await find_similar_in_db(fuzzy_hash, self._repo)

        report = calculate_verdict(module_results)
        duration = time.monotonic() - start

        ioc_meta = next((m.metadata for m in module_results if m.module_name == "ioc"), {})

        report_dict = {
            "verdict": report.verdict.value, "risk_score": report.risk_score,
            "confidence_score": report.confidence_score,
            "detection_names": report.detection_names, "detection_reasons": report.detection_reasons,
            "modules_used": report.modules_used, "recommendations": report.recommendations,
            "hashes": {"md5": hashes.md5, "sha1": hashes.sha1, "sha256": hashes.sha256},
            "file_info": {"name": filename, "size": ident.file_size, "type": ident.detected_type, "mime": ident.mime_type},
            "ioc": ioc_meta,
            "fuzzy_similar": fuzzy_similar,
        }

        await self._cache.set(hashes.sha256, {
            "verdict": report.verdict.value, "risk_score": report.risk_score,
            "confidence_score": report.confidence_score,
            "detection_names": report.detection_names, "detection_reasons": report.detection_reasons,
            "modules_used": report.modules_used, "recommendations": report.recommendations,
        })

        scan_id = self._repo.save_scan_result(
            target_type="file", target_ref=hashes.sha256,
            verdict=report.verdict.value, risk_score=report.risk_score,
            detection_names=report.detection_names, detection_reasons=report.detection_reasons,
            modules_used=report.modules_used, recommendations=report.recommendations,
            scan_duration=duration, raw_report=report_dict,
            guild_id=guild_id, channel_id=channel_id, user_id=user_id,
        )

        if report.verdict.value in ("malicious", "critical", "suspicious", "high_risk"):
            self._repo.record_detection(
                scan_id=scan_id, target_type="file", target_ref=hashes.sha256,
                verdict=report.verdict.value, detection_names=report.detection_names,
                guild_id=guild_id, channel_id=channel_id, user_id=user_id,
            )

        self._repo.increment_stats(guild_id, report.verdict.value, "file", scan_duration=duration)
        logger.info("File scan: %s | %s | score=%d | %.2fs", filename, report.verdict.value, report.risk_score, duration)
        return report, scan_id

    def _check_local_intelligence(self, sha256: str) -> Optional[RiskReport]:
        if is_malware_hash(sha256):
            return RiskReport(
                verdict=Verdict.MALICIOUS, risk_score=100,
                detection_names=["LocalIntel:KnownMalware"],
                detection_reasons=["SHA256 matches known malware hash in local intelligence database"],
                modules_used=["local_intel"], recommendations=["Delete this file immediately."],
                module_results=[],
                confidence_score=100,
            )
        if is_token_grabber_hash(sha256):
            return RiskReport(
                verdict=Verdict.CRITICAL, risk_score=100,
                detection_names=["LocalIntel:TokenGrabber"],
                detection_reasons=["SHA256 matches known Discord token grabber hash"],
                modules_used=["local_intel"],
                recommendations=["This file steals Discord tokens. Delete immediately and change your password."],
                module_results=[],
                confidence_score=100,
            )
        return None

    async def _build_module_tasks(
        self,
        path: Path,
        ident: FileIdentification,
        filename: str,
        sha256: str,
        guild_id: Optional[str] = None,
    ) -> list:
        ext = ident.extension.lower()
        tasks = []

        tasks.append(scan_with_clamav(path, settings.CLAMAV_HOST, settings.CLAMAV_PORT, settings.CLAMAV_ENABLED))
        tasks.append(scan_with_yara(path, settings.YARA_RULES_DIR))
        tasks.append(scan_with_signatures(path))
        tasks.append(analyze_heuristics(path))
        tasks.append(assess_file_reputation(path, sha256, filename, ext, self._repo, guild_id))
        tasks.append(extract_iocs(path))

        is_exe = ext in EXECUTABLE_EXTENSIONS or "executable" in ident.detected_type.lower() or "PE" in ident.detected_type or "ELF" in ident.detected_type
        if is_exe:
            tasks.append(scan_executable(path))
            tasks.append(scan_with_capa(path, settings.CAPA_PATH))
            tasks.append(scan_with_floss(path, settings.FLOSS_PATH))
            tasks.append(scan_with_die(path, settings.DIE_PATH))

        if ext in SCRIPT_EXTENSIONS or "script" in ident.detected_type.lower() or ext in {".txt", ".md"} or ident.detected_type == "Plain Text":
            tasks.append(scan_script(path))

        if ext in IMAGE_EXTENSIONS or "image" in (ident.mime_type or "").lower():
            tasks.append(scan_image(path))
            tasks.append(scan_with_exiftool(path, settings.EXIFTOOL_PATH))
            tasks.append(self._scan_image_with_ocr(path))

        if ext in PDF_EXTENSIONS or "pdf" in (ident.mime_type or "").lower():
            tasks.append(scan_pdf(path))
            tasks.append(scan_with_exiftool(path, settings.EXIFTOOL_PATH))

        if ext in ARCHIVE_EXTENSIONS or "archive" in ident.detected_type.lower():
            tasks.append(self._scan_archive_with_orchestrator(path))

        if ext in OFFICE_EXTENSIONS:
            tasks.append(scan_office(path))
            tasks.append(scan_with_exiftool(path, settings.EXIFTOOL_PATH))

        return tasks

    async def _scan_image_with_ocr(self, path: Path) -> ModuleResult:
        text = await extract_text_from_image(path)
        if not text:
            return ModuleResult(module_name="ocr", risk_score=0, metadata={"status": "no_text_found"})
        score, names, reasons = scan_ocr_text(text)
        return ModuleResult(
            module_name="ocr", risk_score=score,
            detection_names=names, detection_reasons=reasons,
            metadata={"extracted_text": text[:500]},
        )

    async def _scan_archive_with_orchestrator(self, path: Path) -> ModuleResult:
        async def inner_scan(inner_path: Path, depth: int) -> ModuleResult:
            ident = await identify_file(inner_path, settings.MAX_FILE_SIZE_BYTES)
            if not ident.is_supported:
                return ModuleResult(module_name="archive_inner", risk_score=0)
            inner_hashes = await compute_hashes(inner_path)
            inner_tasks = await self._build_module_tasks(inner_path, ident, inner_path.name, inner_hashes.sha256, None)
            results = await asyncio.gather(*inner_tasks, return_exceptions=False)
            combined = calculate_verdict(results)
            return ModuleResult(
                module_name="archive_inner", risk_score=combined.risk_score,
                detection_names=combined.detection_names, detection_reasons=combined.detection_reasons,
            )

        return await scan_archive(
            path=path, max_depth=settings.MAX_ARCHIVE_DEPTH,
            max_extracted_size=settings.MAX_ARCHIVE_SIZE_BYTES,
            temp_dir=settings.TEMP_DIR, inner_scan_fn=inner_scan,
        )

    async def scan_url_text(
        self,
        url: str,
        guild_id: Optional[str] = None,
        channel_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> tuple[RiskReport, str, dict]:
        async with self._semaphore:
            start = time.monotonic()
            uhash = url_hash(url)

            cached = await self._cache.get(f"url:{uhash}")
            if cached:
                return RiskReport(
                    verdict=Verdict(cached["verdict"]), risk_score=cached["risk_score"],
                    detection_names=cached["detection_names"], detection_reasons=cached["detection_reasons"],
                    modules_used=cached["modules_used"], recommendations=cached["recommendations"],
                    module_results=[],
                    confidence_score=cached.get("confidence_score", 100),
                ), "", cached.get("domain_intel", {})

            import tldextract
            extracted = tldextract.extract(url)
            domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain

            local_url_result = None
            if is_phishing_domain(domain):
                local_url_result = ModuleResult(
                    module_name="local_intel", risk_score=95,
                    detection_names=["LocalIntel:PhishingDomain"],
                    detection_reasons=[f"Domain '{domain}' is in the local phishing intelligence database"],
                )
            elif is_scam_domain(domain):
                local_url_result = ModuleResult(
                    module_name="local_intel", risk_score=85,
                    detection_names=["LocalIntel:ScamDomain"],
                    detection_reasons=[f"Domain '{domain}' is in the local scam domain database"],
                )

            domain_intel_task = asyncio.create_task(lookup_domain_intel(domain))
            url_scan_task = asyncio.create_task(scan_url(
                url=url, max_redirects=settings.MAX_REDIRECTS, timeout=settings.URL_TIMEOUT,
                max_download_bytes=settings.MAX_URL_DOWNLOAD_BYTES,
                suspicious_tlds=settings.SUSPICIOUS_TLDS, url_shorteners=settings.URL_SHORTENERS,
            ))

            domain_intel, result = await asyncio.gather(domain_intel_task, url_scan_task)

            age_score, age_reason = assess_domain_age_risk(domain_intel.get("whois", {}).get("age_days"))
            age_module = ModuleResult(
                module_name="domain_intel", risk_score=age_score,
                detection_names=["DomainIntel:YoungDomain"] if age_score > 0 else [],
                detection_reasons=[age_reason] if age_reason else [],
                metadata=domain_intel,
            )

            modules = [result, age_module]
            if local_url_result:
                modules.append(local_url_result)

            report = calculate_verdict(modules)
            duration = time.monotonic() - start

            self._repo.upsert_url_result(
                url=url, url_hash=uhash,
                final_url=result.metadata.get("final_url", url),
                redirect_chain=result.metadata.get("redirect_chain", []),
                ssl_valid=result.metadata.get("ssl_valid"),
                verdict=report.verdict.value, risk_score=report.risk_score,
                detection_reasons=report.detection_reasons,
            )

            scan_id = self._repo.save_scan_result(
                target_type="url", target_ref=url[:500],
                verdict=report.verdict.value, risk_score=report.risk_score,
                detection_names=report.detection_names, detection_reasons=report.detection_reasons,
                modules_used=report.modules_used, recommendations=report.recommendations,
                scan_duration=duration,
                raw_report={"url": url, "url_hash": uhash, "domain_intel": domain_intel, "confidence_score": report.confidence_score, **result.metadata},
                guild_id=guild_id, channel_id=channel_id, user_id=user_id,
            )

            cache_payload = {
                "verdict": report.verdict.value, "risk_score": report.risk_score,
                "confidence_score": report.confidence_score,
                "detection_names": report.detection_names, "detection_reasons": report.detection_reasons,
                "modules_used": report.modules_used, "recommendations": report.recommendations,
                "domain_intel": domain_intel,
            }
            await self._cache.set(f"url:{uhash}", cache_payload, ttl=1800)
            self._repo.increment_stats(guild_id, report.verdict.value, "url", scan_duration=duration)
            return report, scan_id, domain_intel

    async def scan_message_text(
        self,
        text: str,
        guild_id: Optional[str] = None,
        channel_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> tuple[RiskReport, str]:
        start = time.monotonic()
        result = scan_message(text)
        report = calculate_verdict([result])
        duration = time.monotonic() - start

        scan_id = self._repo.save_scan_result(
            target_type="message", target_ref=hash_string(text)[:64],
            verdict=report.verdict.value, risk_score=report.risk_score,
            detection_names=report.detection_names, detection_reasons=report.detection_reasons,
            modules_used=report.modules_used, recommendations=report.recommendations,
            scan_duration=duration, raw_report={"message_preview": text[:200], "confidence_score": report.confidence_score},
            guild_id=guild_id, channel_id=channel_id, user_id=user_id,
        )
        self._repo.increment_stats(guild_id, report.verdict.value, "message", scan_duration=duration)
        return report, scan_id

    def _error_report(self, error: str) -> RiskReport:
        return RiskReport(
            verdict=Verdict.SAFE, risk_score=0,
            detection_names=[], detection_reasons=[f"Scan error: {error}"],
            modules_used=[], recommendations=["Scan could not be completed."],
            module_results=[],
            confidence_score=100,
        )
