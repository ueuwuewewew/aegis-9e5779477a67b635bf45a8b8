import asyncio
import hashlib
import re
import ssl
import unicodedata
from typing import Optional
from urllib.parse import urlparse

import aiohttp

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.url")

HOMOGRAPH_LOOKALIKES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d", "ɡ": "g", "ʟ": "l",
    "ʼ": "'", "ƅ": "b", "ϲ": "c", "ϳ": "j", "ᴋ": "k", "ᴍ": "m",
}

LEGITIMATE_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "facebook.com", "twitter.com", "github.com", "youtube.com",
    "discord.com", "cloudflare.com", "akamai.com", "paypal.com",
    "netflix.com", "steam.com", "steampowered.com", "twitch.tv",
    "reddit.com", "instagram.com", "linkedin.com", "dropbox.com",
}

TYPOSQUATTING_DISTANCE_THRESHOLD = 2

PHISHING_KEYWORDS = [
    "verify", "login", "secure", "account", "update", "confirm",
    "suspend", "validate", "unlock", "restore", "recover", "reset",
    "password", "credential", "billing", "support", "helpdesk",
    "notification", "alert", "urgent", "limited", "access",
]


async def scan_url(
    url: str,
    max_redirects: int,
    timeout: int,
    max_download_bytes: int,
    suspicious_tlds: set,
    url_shorteners: set,
    blocklist: Optional[set] = None,
    inner_file_scan_fn=None,
    temp_dir=None,
) -> ModuleResult:
    parsed = _parse_and_validate(url)
    if parsed is None:
        return ModuleResult(
            module_name="url",
            risk_score=30,
            detection_names=["URL:Invalid"],
            detection_reasons=["URL is malformed or uses an unsupported scheme"],
        )

    detection_names = []
    detection_reasons = []
    scores = []
    metadata = {"original_url": url, "redirect_chain": [], "final_url": url, "ssl_valid": None}

    if blocklist and url in blocklist:
        return ModuleResult(
            module_name="url",
            risk_score=95,
            detection_names=["URL:Blocklisted"],
            detection_reasons=["URL is on the local blocklist"],
            metadata=metadata,
        )

    hostname = parsed.netloc.lower().lstrip("www.")

    if hostname in url_shorteners:
        scores.append(25)
        detection_names.append("URL:Shortener")
        detection_reasons.append(f"URL shortener detected: {hostname}")

    tld_score = _check_tld(parsed.netloc, suspicious_tlds)
    if tld_score > 0:
        scores.append(tld_score)
        detection_names.append("URL:SuspiciousTLD")
        detection_reasons.append(f"Suspicious TLD detected in: {parsed.netloc}")

    homograph_score = _check_homograph(parsed.netloc)
    if homograph_score > 0:
        scores.append(homograph_score)
        detection_names.append("URL:HomographAttack")
        detection_reasons.append(f"Possible homograph attack in domain: {parsed.netloc}")

    typosquatting_target = _check_typosquatting(hostname, LEGITIMATE_DOMAINS)
    if typosquatting_target:
        scores.append(70)
        detection_names.append("URL:Typosquatting")
        detection_reasons.append(
            f"Domain '{hostname}' appears to typosquat '{typosquatting_target}'"
        )

    phishing_score = _check_phishing_keywords(url)
    if phishing_score > 0:
        scores.append(phishing_score)
        detection_names.append("URL:PhishingKeywords")
        detection_reasons.append("URL contains phishing-related keywords")

    try:
        redirect_chain, final_url, ssl_valid, content_type, http_score, http_reasons, http_names = (
            await _follow_redirects(url, max_redirects, timeout)
        )
        metadata["redirect_chain"] = redirect_chain
        metadata["final_url"] = final_url
        metadata["ssl_valid"] = ssl_valid
        metadata["content_type"] = content_type
        scores.extend(http_score)
        detection_names.extend(http_names)
        detection_reasons.extend(http_reasons)

        if not ssl_valid and parsed.scheme == "https":
            scores.append(40)
            detection_names.append("URL:InvalidSSL")
            detection_reasons.append("HTTPS URL has invalid or untrusted SSL certificate")

    except Exception as exc:
        logger.debug("URL follow failed: %s", exc)
        metadata["error"] = str(exc)

    risk_score = min(100, max(scores, default=0))
    return ModuleResult(
        module_name="url",
        risk_score=risk_score,
        detection_names=detection_names,
        detection_reasons=detection_reasons,
        metadata=metadata,
    )


def _parse_and_validate(url: str) -> Optional[object]:
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return None
        if not parsed.netloc:
            return None
        return parsed
    except Exception:
        return None


async def _follow_redirects(
    url: str, max_redirects: int, timeout: int
) -> tuple[list, str, Optional[bool], str, list, list, list]:
    chain = [url]
    scores = []
    reasons = []
    names = []
    ssl_valid = None
    content_type = ""
    current_url = url

    connector = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        for _ in range(max_redirects):
            try:
                async with session.get(
                    current_url,
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=timeout),
                    headers={"User-Agent": "Mozilla/5.0 (Aegis Security Scanner)"},
                ) as resp:
                    try:
                        ctx = resp.connection.transport.get_extra_info("ssl_object")
                        if ctx:
                            ssl_valid = True
                    except Exception:
                        pass

                    content_type = resp.headers.get("Content-Type", "")

                    if resp.status in (301, 302, 303, 307, 308):
                        location = resp.headers.get("Location", "")
                        if not location:
                            break
                        if len(chain) >= max_redirects:
                            scores.append(35)
                            names.append("URL:TooManyRedirects")
                            reasons.append(f"URL exceeded maximum redirect limit ({max_redirects})")
                            break
                        chain.append(location)
                        current_url = location
                        continue

                    if resp.status >= 400:
                        scores.append(15)
                        reasons.append(f"URL returned HTTP {resp.status}")

                    break

            except aiohttp.ClientSSLError:
                ssl_valid = False
                break
            except Exception:
                break

    if len(chain) > 3:
        scores.append(20)
        names.append("URL:LongRedirectChain")
        reasons.append(f"URL has a long redirect chain ({len(chain)} hops)")

    return chain, current_url, ssl_valid, content_type, scores, reasons, names


def _check_tld(netloc: str, suspicious_tlds: set) -> int:
    for tld in suspicious_tlds:
        if netloc.endswith(tld):
            return 45
    return 0


def _check_homograph(netloc: str) -> int:
    normalized = ""
    for ch in netloc:
        normalized += HOMOGRAPH_LOOKALIKES.get(ch, ch)
    if normalized != netloc:
        return 75
    try:
        if netloc != netloc.encode("ascii").decode("ascii"):
            return 65
    except (UnicodeEncodeError, UnicodeDecodeError):
        return 65
    return 0


def _check_typosquatting(hostname: str, legitimate: set) -> Optional[str]:
    for legit in legitimate:
        if hostname == legit:
            return None
        dist = _levenshtein(hostname, legit)
        if 0 < dist <= TYPOSQUATTING_DISTANCE_THRESHOLD:
            return legit
    return None


def _check_phishing_keywords(url: str) -> int:
    url_lower = url.lower()
    matches = sum(1 for kw in PHISHING_KEYWORDS if kw in url_lower)
    if matches >= 3:
        return 55
    if matches >= 2:
        return 35
    return 0


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[len(b)]


def url_hash(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()
