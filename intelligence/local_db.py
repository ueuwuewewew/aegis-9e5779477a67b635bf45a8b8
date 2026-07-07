import json
import re
from pathlib import Path
from typing import Optional

from utils.logging_setup import get_logger

logger = get_logger("intelligence.local_db")

INTEL_DIR = Path(__file__).parent / "data"

_phishing_domains: set[str] = set()
_scam_domains: set[str] = set()
_malware_hashes: set[str] = set()
_token_grabber_hashes: set[str] = set()
_whitelisted_hashes: set[str] = set()
_loaded = False


def load_intelligence() -> None:
    global _phishing_domains, _scam_domains, _malware_hashes, _token_grabber_hashes, _whitelisted_hashes, _loaded
    INTEL_DIR.mkdir(parents=True, exist_ok=True)

    _phishing_domains = _load_set(INTEL_DIR / "phishing_domains.txt")
    _scam_domains = _load_set(INTEL_DIR / "scam_domains.txt")
    _malware_hashes = _load_set(INTEL_DIR / "malware_hashes.txt")
    _token_grabber_hashes = _load_set(INTEL_DIR / "token_grabber_hashes.txt")
    _whitelisted_hashes = _load_set(INTEL_DIR / "whitelisted_hashes.txt")
    _loaded = True

    logger.info(
        "Intelligence loaded: %d phishing domains, %d scam domains, %d malware hashes, %d token grabber hashes",
        len(_phishing_domains), len(_scam_domains), len(_malware_hashes), len(_token_grabber_hashes),
    )


def _load_set(path: Path) -> set[str]:
    if not path.exists():
        path.write_text("# One entry per line. Lines starting with # are comments.\n")
        return set()
    entries = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            entries.add(line.lower())
    return entries


def is_phishing_domain(domain: str) -> bool:
    d = domain.lower().lstrip("www.")
    return d in _phishing_domains or _matches_suffix(d, _phishing_domains)


def is_scam_domain(domain: str) -> bool:
    d = domain.lower().lstrip("www.")
    return d in _scam_domains or _matches_suffix(d, _scam_domains)


def is_malware_hash(sha256: str) -> bool:
    return sha256.lower() in _malware_hashes


def is_token_grabber_hash(sha256: str) -> bool:
    return sha256.lower() in _token_grabber_hashes


def is_whitelisted_hash(sha256: str) -> bool:
    return sha256.lower() in _whitelisted_hashes


def _matches_suffix(domain: str, domain_set: set[str]) -> bool:
    parts = domain.split(".")
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate in domain_set:
            return True
    return False


def add_phishing_domain(domain: str) -> None:
    _phishing_domains.add(domain.lower())
    _append_to_file(INTEL_DIR / "phishing_domains.txt", domain.lower())


def add_scam_domain(domain: str) -> None:
    _scam_domains.add(domain.lower())
    _append_to_file(INTEL_DIR / "scam_domains.txt", domain.lower())



def add_malware_hash(sha256: str) -> None:
    _malware_hashes.add(sha256.lower())
    _append_to_file(INTEL_DIR / "malware_hashes.txt", sha256.lower())


def add_token_grabber_hash(sha256: str) -> None:
    _token_grabber_hashes.add(sha256.lower())
    _append_to_file(INTEL_DIR / "token_grabber_hashes.txt", sha256.lower())


def add_whitelist_hash(sha256: str) -> None:
    _whitelisted_hashes.add(sha256.lower())
    _append_to_file(INTEL_DIR / "whitelisted_hashes.txt", sha256.lower())


def _append_to_file(path: Path, value: str) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(value + "\n")


def get_intel_stats() -> dict:
    return {
        "phishing_domains": len(_phishing_domains),
        "scam_domains": len(_scam_domains),
        "malware_hashes": len(_malware_hashes),
        "token_grabber_hashes": len(_token_grabber_hashes),
        "whitelisted_hashes": len(_whitelisted_hashes),
    }
