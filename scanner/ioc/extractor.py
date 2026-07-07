import asyncio
import re
from dataclasses import dataclass, field
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.ioc")

URL_PATTERN = re.compile(r"https?://[^\s\x00-\x1f\"'<>\)]{8,}", re.I)
IP_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_PATTERN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)
EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
REGISTRY_KEY_PATTERN = re.compile(r"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\[^\s\x00\"]{4,}", re.I)
MUTEX_PATTERN = re.compile(r'(?:CreateMutex|OpenMutex)\s*\([^)]{0,100}\)', re.I)
BITCOIN_PATTERN = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
ETH_PATTERN = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
FILE_PATH_PATTERN = re.compile(r'(?:[A-Za-z]:\\|/(?:etc|tmp|var|home|root|proc|usr)/)(?:[^\s\x00"<>|?*]{1,260})', re.I)
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

SUSPICIOUS_IP_RANGES = [
    re.compile(r"^(?:192\.168\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.)"),
    re.compile(r"^(?:185\.220\.|198\.96\.|45\.142\.|91\.108\.)"),
]

C2_INDICATORS = [
    re.compile(r"/(?:gate|panel|connect|checkin|report|update|task|cmd|shell|upload)\b", re.I),
    re.compile(r"\bC2\b|\bC&C\b|command.and.control", re.I),
]


@dataclass
class IOCReport:
    urls: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    registry_keys: list[str] = field(default_factory=list)
    file_paths: list[str] = field(default_factory=list)
    bitcoin_addresses: list[str] = field(default_factory=list)
    eth_addresses: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    c2_indicators: list[str] = field(default_factory=list)


async def extract_iocs(path: Path) -> ModuleResult:
    return await asyncio.to_thread(_extract_sync, path)


def _extract_sync(path: Path) -> ModuleResult:
    try:
        raw = path.read_bytes()
    except Exception as exc:
        return ModuleResult(module_name="ioc", risk_score=0, error=str(exc))

    text = raw.decode("latin-1", errors="replace")

    report = IOCReport()
    scores = []
    detection_names = []
    detection_reasons = []

    report.urls = list(dict.fromkeys(URL_PATTERN.findall(text)))[:50]
    report.ip_addresses = list(dict.fromkeys(IP_PATTERN.findall(text)))[:30]
    report.domains = list(dict.fromkeys(DOMAIN_PATTERN.findall(text)))[:50]
    report.emails = list(dict.fromkeys(EMAIL_PATTERN.findall(text)))[:20]
    report.registry_keys = list(dict.fromkeys(REGISTRY_KEY_PATTERN.findall(text)))[:20]
    report.file_paths = list(dict.fromkeys(FILE_PATH_PATTERN.findall(text)))[:20]
    report.bitcoin_addresses = list(dict.fromkeys(BITCOIN_PATTERN.findall(text)))[:10]
    report.eth_addresses = list(dict.fromkeys(ETH_PATTERN.findall(text)))[:10]
    report.cve_ids = list(dict.fromkeys(CVE_PATTERN.findall(text)))[:10]

    for url in report.urls:
        for pattern in C2_INDICATORS:
            if pattern.search(url):
                report.c2_indicators.append(url)
                scores.append(65)
                detection_names.append("IOC:C2Indicator")
                detection_reasons.append(f"Possible C2 URL pattern: {url[:80]}")
                break

    if report.bitcoin_addresses:
        scores.append(40)
        detection_names.append(f"IOC:BitcoinAddress({len(report.bitcoin_addresses)})")
        detection_reasons.append(f"Found {len(report.bitcoin_addresses)} Bitcoin address(es) — possible ransom or payment demand")

    if report.eth_addresses:
        scores.append(35)
        detection_names.append(f"IOC:EthereumAddress({len(report.eth_addresses)})")
        detection_reasons.append(f"Found {len(report.eth_addresses)} Ethereum address(es)")

    suspicious_ips = []
    for ip in report.ip_addresses:
        if not any(r.match(ip) for r in SUSPICIOUS_IP_RANGES):
            suspicious_ips.append(ip)
    if suspicious_ips:
        scores.append(30)
        detection_names.append(f"IOC:ExternalIP({len(suspicious_ips)})")
        detection_reasons.append(f"Found {len(suspicious_ips)} external IP address(es): {', '.join(suspicious_ips[:3])}")

    run_keys = [k for k in report.registry_keys if "\\Run" in k or "\\RunOnce" in k]
    if run_keys:
        scores.append(55)
        detection_names.append("IOC:PersistenceRegistryKey")
        detection_reasons.append(f"Registry persistence key found: {run_keys[0][:80]}")

    return ModuleResult(
        module_name="ioc",
        risk_score=min(100, max(scores, default=0)),
        detection_names=list(dict.fromkeys(detection_names)),
        detection_reasons=list(dict.fromkeys(detection_reasons)),
        metadata={
            "urls": report.urls[:10],
            "ip_addresses": report.ip_addresses[:10],
            "domains": report.domains[:10],
            "emails": report.emails[:5],
            "registry_keys": report.registry_keys[:5],
            "file_paths": report.file_paths[:5],
            "bitcoin_addresses": report.bitcoin_addresses,
            "eth_addresses": report.eth_addresses,
            "cve_ids": report.cve_ids,
            "c2_indicators": report.c2_indicators[:5],
        },
    )
