import re
from dataclasses import dataclass, field

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.message")


@dataclass
class ScamPattern:
    category: str
    pattern: re.Pattern
    score: int
    reason: str


SCAM_PATTERNS: list[ScamPattern] = [
    ScamPattern("FakeNitro", re.compile(
        r"free\s+(?:discord\s+)?nitro|nitro\s+(?:gift|giveaway|free)|claim.*nitro|nitro.*claim",
        re.I
    ), 75, "Fake Discord Nitro offer"),
    ScamPattern("FakeNitro", re.compile(
        r"discordgift\.|discord\.gift\.|\bdiscord\s*-\s*gift\b|discord\.gg/free",
        re.I
    ), 80, "Fake Discord gift link"),
    ScamPattern("FakeVerification", re.compile(
        r"verify\s+your\s+(?:discord|account)|account\s+(?:has been|will be)\s+(?:sus|ban|delet|terminat)",
        re.I
    ), 70, "Fake Discord verification/suspension threat"),
    ScamPattern("FakeVerification", re.compile(
        r"verify.*bot|captcha.*discord|discord.*verify.*click",
        re.I
    ), 65, "Fake Discord bot verification"),
    ScamPattern("FakeRobux", re.compile(
        r"free\s+robux|robux\s+(?:giveaway|generator|hack|cheat)|claim.*robux|get.*robux.*free",
        re.I
    ), 75, "Fake Robux offer"),
    ScamPattern("CryptoScam", re.compile(
        r"(?:double|triple|10x)\s+(?:your\s+)?(?:bitcoin|btc|eth|crypto)|send\s+\d+\s*btc.*receive",
        re.I
    ), 90, "Cryptocurrency doubling scam"),
    ScamPattern("CryptoScam", re.compile(
        r"crypto\s+(?:giveaway|investment|signal)|(?:guaranteed|100%)\s+(?:profit|return|roi)",
        re.I
    ), 80, "Cryptocurrency investment scam"),
    ScamPattern("CryptoScam", re.compile(
        r"(?:elon|musk|binance|coinbase)\s+(?:giveaway|giving\s+away|airdrop)",
        re.I
    ), 85, "Fake celebrity crypto giveaway"),
    ScamPattern("PhishingLink", re.compile(
        r"(?:login|sign.?in|verify|confirm)\s+(?:your\s+)?(?:account|password|credentials)\s+(?:at|via|through|on)",
        re.I
    ), 75, "Credential phishing attempt"),
    ScamPattern("PhishingLink", re.compile(
        r"(?:click|tap|visit|go\s+to)\s+(?:here|this\s+link|below).*(?:login|verify|secure|account)",
        re.I
    ), 65, "Phishing link with urgency"),
    ScamPattern("InvestmentScam", re.compile(
        r"(?:invest|deposit)\s+\$?\d+.*(?:earn|make|receive)\s+\$?\d+|passive\s+income.*crypto",
        re.I
    ), 80, "Investment/passive income scam"),
    ScamPattern("InvestmentScam", re.compile(
        r"(?:forex|binary\s+option|pump|trading\s+signal).*guaranteed|signal\s+group.*profit",
        re.I
    ), 75, "Forex/trading signal scam"),
    ScamPattern("FakeSupport", re.compile(
        r"(?:discord|steam|microsoft|apple|amazon)\s+support.*dm|dm.*(?:discord|steam|microsoft)\s+support",
        re.I
    ), 70, "Fake support impersonation"),
    ScamPattern("FakeSupport", re.compile(
        r"official\s+(?:discord|steam|microsoft|apple|amazon|support)\s+team.*contact",
        re.I
    ), 65, "Fake official team contact"),
    ScamPattern("SocialEngineering", re.compile(
        r"(?:urgent|immediately|right\s+now|asap|24\s*hours?|time\s+is\s+running\s+out|limited\s+time)",
        re.I
    ), 30, "Urgency tactic detected"),
    ScamPattern("SocialEngineering", re.compile(
        r"you\s+(?:have\s+been|are)\s+(?:selected|chosen|won|gifted)|congratulations.*(?:winner|selected|chosen)",
        re.I
    ), 55, "Fake prize/selection notification"),
    ScamPattern("SocialEngineering", re.compile(
        r"(?:send|transfer|give)\s+(?:me|us)\s+(?:your\s+)?(?:password|credentials|login|token|email)",
        re.I
    ), 90, "Direct credential harvesting"),
    ScamPattern("CelebrityImpersonation", re.compile(
        r"(?:i\s+am|this\s+is)\s+(?:elon\s+musk|bill\s+gates|jeff\s+bezos|mark\s+zuckerberg|mr\s+beast)",
        re.I
    ), 85, "Celebrity impersonation"),
    ScamPattern("SteamScam", re.compile(
        r"(?:steam|cs.?go|counter.?strike).*(?:trade|offer|skin|knife).*(?:free|cheap|deal)|steamcommunity\.com\S*trade",
        re.I
    ), 70, "Steam trading scam"),
    ScamPattern("TokenGrabber", re.compile(
        r"(?:your\s+)?(?:discord\s+)?token|authorization\s+token|self.?bot\s+token",
        re.I
    ), 80, "Discord token reference"),
    ScamPattern("FakeGiveaway", re.compile(
        r"giveaway.*(?:like|retweet|share|join|follow|react).*(?:to\s+)?(?:win|enter|participate)",
        re.I
    ), 40, "Engagement-bait giveaway"),
    ScamPattern("NFTScam", re.compile(
        r"(?:free|exclusive|rare)\s+nft|nft\s+(?:giveaway|mint|drop)|mint.*nft.*free",
        re.I
    ), 60, "NFT scam or fake drop"),
    ScamPattern("SurveyScam", re.compile(
        r"complete\s+(?:a\s+)?(?:survey|questionnaire|form).*(?:earn|win|receive|get)\s+\$",
        re.I
    ), 55, "Survey scam"),
    ScamPattern("JobScam", re.compile(
        r"(?:earn|make)\s+\$\d+.*(?:per\s+(?:day|hour|week)|daily|weekly|monthly)\s+(?:from\s+home|online|remote)",
        re.I
    ), 65, "Work-from-home job scam"),
]

SUSPICION_BOOSTERS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(r"https?://\S+", re.I), 10, "Contains URL"),
    (re.compile(r"(?:dm|message|contact)\s+me|slide\s+into.*dms", re.I), 15, "Requests DM contact"),
    (re.compile(r"\b(?:definitely|absolutely|100%|guaranteed)\s+(?:safe|legit|real|official)\b", re.I), 20, "Legitimacy overassurance"),
    (re.compile(r"don['\']t\s+(?:tell|share|show|screenshot)", re.I), 25, "Secrecy request"),
    (re.compile(r"trust\s+me|i\s+promise|honest(?:ly)?|swear", re.I), 15, "Trust-building language"),
]


def scan_message(text: str) -> ModuleResult:
    if not text or not text.strip():
        return ModuleResult(module_name="message", risk_score=0)

    detection_names = []
    detection_reasons = []
    category_scores: dict[str, int] = {}

    for sp in SCAM_PATTERNS:
        if sp.pattern.search(text):
            existing = category_scores.get(sp.category, 0)
            category_scores[sp.category] = max(existing, sp.score)
            detection_names.append(f"Scam:{sp.category}")
            if sp.reason not in detection_reasons:
                detection_reasons.append(sp.reason)

    boost = 0
    for bpattern, bscore, breason in SUSPICION_BOOSTERS:
        if bpattern.search(text):
            boost += bscore
            detection_reasons.append(f"Booster: {breason}")

    base_score = sum(category_scores.values())
    boosted_score = min(100, base_score + boost)

    unique_names = list(dict.fromkeys(detection_names))
    unique_reasons = list(dict.fromkeys(detection_reasons))

    return ModuleResult(
        module_name="message",
        risk_score=boosted_score,
        detection_names=unique_names,
        detection_reasons=unique_reasons,
        metadata={
            "categories": list(category_scores.keys()),
            "category_scores": category_scores,
            "message_length": len(text),
        },
    )
