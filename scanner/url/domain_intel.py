import asyncio
import socket
from datetime import datetime, timezone
from typing import Optional

from utils.logging_setup import get_logger

logger = get_logger("scanner.url.domain_intel")


async def lookup_domain_intel(domain: str) -> dict:
    results = await asyncio.gather(
        _dns_lookup(domain),
        _whois_lookup(domain),
        return_exceptions=True,
    )
    dns = results[0] if not isinstance(results[0], Exception) else {}
    whois = results[1] if not isinstance(results[1], Exception) else {}
    return {"dns": dns, "whois": whois}


async def _dns_lookup(domain: str) -> dict:
    return await asyncio.to_thread(_dns_sync, domain)


def _dns_sync(domain: str) -> dict:
    records: dict = {}
    clean = domain.lstrip("www.")

    try:
        records["a"] = [str(r) for r in _resolve(clean, "A")]
    except Exception:
        records["a"] = []

    try:
        records["mx"] = [str(r) for r in _resolve(clean, "MX")]
    except Exception:
        records["mx"] = []

    try:
        records["ns"] = [str(r) for r in _resolve(clean, "NS")]
    except Exception:
        records["ns"] = []

    try:
        records["txt"] = [str(r) for r in _resolve(clean, "TXT")]
    except Exception:
        records["txt"] = []

    try:
        import dns.resolver
        answers = dns.resolver.resolve(clean, "CNAME")
        records["cname"] = [str(r) for r in answers]
    except Exception:
        records["cname"] = []

    return records


def _resolve(domain: str, rtype: str) -> list:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(domain, rtype, lifetime=5)
        return list(answers)
    except ImportError:
        return []
    except Exception:
        return []


async def _whois_lookup(domain: str) -> dict:
    return await asyncio.to_thread(_whois_sync, domain)


def _whois_sync(domain: str) -> dict:
    try:
        import whois as pywhois
        w = pywhois.whois(domain)
        creation = w.creation_date
        expiration = w.expiration_date

        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(expiration, list):
            expiration = expiration[0]

        age_days = None
        if creation:
            if isinstance(creation, datetime):
                if creation.tzinfo is None:
                    creation = creation.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - creation).days

        return {
            "registrar": str(w.registrar or ""),
            "creation_date": str(creation or ""),
            "expiration_date": str(expiration or ""),
            "age_days": age_days,
            "country": str(w.country or ""),
            "name_servers": [str(ns) for ns in (w.name_servers or [])[:4]],
        }
    except ImportError:
        return {}
    except Exception as exc:
        logger.debug("WHOIS lookup failed for %s: %s", domain, exc)
        return {}


def assess_domain_age_risk(age_days: Optional[int]) -> tuple[int, str]:
    if age_days is None:
        return 0, ""
    if age_days < 7:
        return 70, f"Domain is only {age_days} day(s) old — very high risk"
    if age_days < 30:
        return 50, f"Domain is only {age_days} day(s) old — newly registered"
    if age_days < 90:
        return 25, f"Domain is {age_days} day(s) old — relatively new"
    return 0, ""
