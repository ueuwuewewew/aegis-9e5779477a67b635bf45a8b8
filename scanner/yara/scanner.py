import asyncio
from pathlib import Path
from typing import Optional

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.yara")

SEVERITY_SCORES = {
    "critical": 95,
    "high": 80,
    "medium": 55,
    "low": 25,
    "info": 10,
}


async def scan_with_yara(path: Path, rules_dir: Path) -> ModuleResult:
    return await asyncio.to_thread(_scan_sync, path, rules_dir)


def _scan_sync(path: Path, rules_dir: Path) -> ModuleResult:
    try:
        import yara

        rule_files = list(rules_dir.rglob("*.yar")) + list(rules_dir.rglob("*.yara"))
        if not rule_files:
            return ModuleResult(
                module_name="yara",
                risk_score=0,
                metadata={"status": "no_rules"},
            )

        sources = {}
        for rf in rule_files:
            try:
                sources[rf.stem] = str(rf)
            except Exception:
                pass

        try:
            rules = yara.compile(filepaths=sources)
        except yara.SyntaxError as exc:
            logger.warning("YARA rule compilation error: %s", exc)
            return ModuleResult(
                module_name="yara",
                risk_score=0,
                error=str(exc),
            )

        matches = rules.match(str(path), timeout=30)
        if not matches:
            return ModuleResult(
                module_name="yara",
                risk_score=0,
                metadata={"status": "clean", "rules_checked": len(rule_files)},
            )

        detection_names = []
        detection_reasons = []
        max_score = 0

        for match in matches:
            severity = "medium"
            description = ""
            for tag in match.tags:
                if tag.lower() in SEVERITY_SCORES:
                    severity = tag.lower()
                    break
            if hasattr(match, "meta"):
                description = match.meta.get("description", "")
                meta_severity = match.meta.get("severity", "").lower()
                if meta_severity in SEVERITY_SCORES:
                    severity = meta_severity

            score = SEVERITY_SCORES.get(severity, 50)
            max_score = max(max_score, score)
            detection_names.append(f"YARA:{match.rule}")
            reason = f"YARA rule matched: {match.rule}"
            if description:
                reason += f" — {description}"
            detection_reasons.append(reason)

        return ModuleResult(
            module_name="yara",
            risk_score=max_score,
            detection_names=detection_names,
            detection_reasons=detection_reasons,
            metadata={
                "matched_rules": [m.rule for m in matches],
                "rules_checked": len(rule_files),
            },
        )

    except ImportError:
        return ModuleResult(
            module_name="yara",
            risk_score=0,
            error="yara-python not installed",
        )
    except Exception as exc:
        logger.warning("YARA scan failed: %s", exc)
        return ModuleResult(
            module_name="yara",
            risk_score=0,
            error=str(exc),
        )
