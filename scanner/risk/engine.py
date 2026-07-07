from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Verdict(str, Enum):
    SAFE = "safe"
    LOW_RISK = "low_risk"
    SUSPICIOUS = "suspicious"
    HIGH_RISK = "high_risk"
    MALICIOUS = "malicious"
    CRITICAL = "critical"

    def display(self) -> str:
        return {
            "safe": "Safe",
            "low_risk": "Low Risk",
            "suspicious": "Suspicious",
            "high_risk": "High Risk",
            "malicious": "Malicious",
            "critical": "Critical",
        }[self.value]

    def color(self) -> int:
        return {
            "safe": 0x2ECC71,
            "low_risk": 0xF1C40F,
            "suspicious": 0xE67E22,
            "high_risk": 0xD35400,
            "malicious": 0xE74C3C,
            "critical": 0x8B0000,
        }[self.value]


@dataclass
class ModuleResult:
    module_name: str
    risk_score: int
    detection_names: list[str] = field(default_factory=list)
    detection_reasons: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    error: Optional[str] = None


@dataclass
class RiskReport:
    verdict: Verdict
    risk_score: int
    detection_names: list[str]
    detection_reasons: list[str]
    modules_used: list[str]
    recommendations: list[str]
    module_results: list[ModuleResult]
    confidence_score: int = 100


SCORE_THRESHOLDS = {
    Verdict.CRITICAL:   92,
    Verdict.MALICIOUS:  72,
    Verdict.HIGH_RISK:  55,
    Verdict.SUSPICIOUS: 38,
    Verdict.LOW_RISK:   15,
    Verdict.SAFE:        0,
}

MODULE_WEIGHTS: dict[str, float] = {
    "clamav":       2.0,
    "yara":         1.8,
    "signature":    1.8,
    "hash":         2.0,
    "reputation":   1.2,
    "local_intel":  2.0,
    "capa":         1.3,
    "executable":   1.1,
    "script":       1.1,
    "pdf":          1.0,
    "office":       1.0,
    "archive":      0.9,
    "url":          1.1,
    "message":      0.9,
    "heuristic":    0.8,
    "domain_intel": 0.9,
    "image":        0.7,
    "ocr":          0.7,
    "floss":        0.8,
    "die":          0.6,
    "exif":         0.4,
    "fuzzy":        0.7,
}

MODULE_CONFIDENCE: dict[str, int] = {
    "clamav":       97,
    "yara":         92,
    "signature":    95,
    "hash":         100,
    "local_intel":  98,
    "reputation":   70,
    "capa":         78,
    "executable":   80,
    "script":       80,
    "pdf":          78,
    "office":       78,
    "archive":      80,
    "url":          82,
    "message":      72,
    "heuristic":    60,
    "domain_intel": 75,
    "image":        65,
    "ocr":          65,
    "floss":        72,
    "die":          68,
    "exif":         55,
    "fuzzy":        68,
}

RECOMMENDATIONS: dict[str, list[str]] = {
    Verdict.CRITICAL: [
        "Do not open or execute this file under any circumstances.",
        "Delete the content immediately.",
        "Report the sender to Discord Trust & Safety.",
        "Consider changing credentials if already interacted with.",
        "Run a full system antivirus scan.",
    ],
    Verdict.MALICIOUS: [
        "Do not open or execute this file.",
        "Delete the message and content.",
        "Report the sender.",
        "Run a system antivirus scan.",
    ],
    Verdict.HIGH_RISK: [
        "Strong indicators of malicious content detected.",
        "Do not open or execute the file.",
        "Delete the file and alert moderators.",
    ],
    Verdict.SUSPICIOUS: [
        "Exercise caution before opening.",
        "Verify the sender through a trusted channel.",
        "Do not execute scripts or files from untrusted sources.",
    ],
    Verdict.LOW_RISK: [
        "Verify the sender before opening.",
        "Be cautious — some minor indicators were found.",
    ],
    Verdict.SAFE: [
        "No threats detected. Standard caution still advised.",
    ],
}


def calculate_verdict(module_results: list[ModuleResult]) -> RiskReport:
    """
    Aggregate module results into a final verdict using weighted scoring.

    Scoring approach:
    - Weighted average of all module scores (weighted by module reliability).
    - Hard overrides: definitive hits from ClamAV/YARA/hash immediately escalate the verdict.
    - Heuristic-only results are capped to avoid false positives.
    """
    all_names: list[str] = []
    all_reasons: list[str] = []
    modules_used: list[str] = []
    weighted_score = 0.0
    total_weight = 0.0

    authoritative_hits = []
    supporting_scores = []

    for result in module_results:
        modules_used.append(result.module_name)
        if result.error:
            continue

        weight = MODULE_WEIGHTS.get(result.module_name, 1.0)
        weighted_score += result.risk_score * weight
        total_weight += weight
        all_names.extend(result.detection_names)
        all_reasons.extend(result.detection_reasons)

        if result.module_name in ("clamav", "yara", "signature", "hash", "local_intel", "script", "executable", "pdf", "office"):
            if result.risk_score > 0:
                authoritative_hits.append(result)
        else:
            if result.risk_score > 0:
                supporting_scores.append(result)

    raw_score = int(weighted_score / total_weight) if total_weight > 0 else 0

    heuristic_only = (
        len(authoritative_hits) == 0 and
        all(r.module_name in ("heuristic",) for r in supporting_scores if r.risk_score > 0)
    )
    if heuristic_only:
        raw_score = min(raw_score, SCORE_THRESHOLDS[Verdict.HIGH_RISK] - 1)

    risk_score = min(100, raw_score)

    verdict = Verdict.SAFE
    for v in [Verdict.CRITICAL, Verdict.MALICIOUS, Verdict.HIGH_RISK, Verdict.SUSPICIOUS, Verdict.LOW_RISK]:
        if risk_score >= SCORE_THRESHOLDS[v]:
            verdict = v
            break

    for r in authoritative_hits:
        if r.risk_score >= 90:
            verdict = max_verdict(verdict, Verdict.MALICIOUS)
        if r.risk_score >= 95:
            verdict = max_verdict(verdict, Verdict.CRITICAL)
        if r.module_name == "clamav" and r.risk_score >= 80:
            verdict = max_verdict(verdict, Verdict.MALICIOUS)
        if r.module_name in ("yara", "signature") and r.risk_score >= 90:
            verdict = max_verdict(verdict, Verdict.CRITICAL)

    if verdict != Verdict.SAFE:
        risk_score = max(risk_score, SCORE_THRESHOLDS[verdict])
        if authoritative_hits:
            risk_score = max(risk_score, max(r.risk_score for r in authoritative_hits))

    confidence_score = _calculate_confidence(module_results, verdict, authoritative_hits)

    unique_names = list(dict.fromkeys(all_names))
    unique_reasons = list(dict.fromkeys(all_reasons))

    if verdict == Verdict.SAFE:
        unique_names = []
        unique_reasons = []

    return RiskReport(
        verdict=verdict,
        risk_score=risk_score,
        detection_names=unique_names,
        detection_reasons=unique_reasons,
        modules_used=modules_used,
        recommendations=RECOMMENDATIONS[verdict],
        module_results=module_results,
        confidence_score=confidence_score,
    )


def _calculate_confidence(
    module_results: list[ModuleResult],
    verdict: Verdict,
    authoritative_hits: list[ModuleResult],
) -> int:
    """
    Calculate confidence score (0-100).

    Logic:
    - Safe from no detections at all → 100%
    - Safe verdict despite some heuristic noise → 90% (we classified it safe but saw something)
    - Authoritative hits (ClamAV/YARA/hash) → very high confidence (95+)
    - Only heuristic hits → lower confidence (55-70) — we're less sure
    - Multiple independent engines agreeing → confidence bonus
    - Errored critical engines → confidence penalty
    """
    if verdict == Verdict.SAFE:
        any_noise = any(r.risk_score > 0 for r in module_results if not r.error)
        return 90 if any_noise else 100

    active_detections = [r for r in module_results if not r.error and r.risk_score > 15]
    if not active_detections:
        return 65

    base_conf = sum(
        MODULE_CONFIDENCE.get(r.module_name, 65) for r in active_detections
    ) / len(active_detections)

    auth_bonus = min(20, len(authoritative_hits) * 12)

    corroboration_bonus = min(10, max(0, (len(active_detections) - 1) * 4))

    error_modules = [r.module_name for r in module_results if r.error]
    error_penalty = sum(15 for m in error_modules if m in ("clamav", "yara", "signature"))

    final_conf = min(100, max(0, int(base_conf + auth_bonus + corroboration_bonus - error_penalty)))
    return final_conf


def max_verdict(a: Verdict, b: Verdict) -> Verdict:
    order = [Verdict.SAFE, Verdict.LOW_RISK, Verdict.SUSPICIOUS, Verdict.HIGH_RISK, Verdict.MALICIOUS, Verdict.CRITICAL]
    return a if order.index(a) >= order.index(b) else b
