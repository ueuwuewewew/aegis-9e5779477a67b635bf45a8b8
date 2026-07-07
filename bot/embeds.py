import json
from datetime import datetime
from typing import Optional

import discord

from scanner.risk.engine import RiskReport, Verdict

VERDICT_EMOJI = {
    "safe": "",
    "low_risk": "",
    "suspicious": "",
    "high_risk": "",
    "malicious": "",
    "critical": "",
}

MODULE_EMOJI = {}


def _module_tag(module: str) -> str:
    return f"• {module}"


def build_file_scan_embed(
    report: RiskReport,
    scan_id: str,
    filename: str,
    file_size: int,
    file_type: str,
    hashes: Optional[dict] = None,
    duration: float = 0.0,
    ioc_metadata: Optional[dict] = None,
    fuzzy_similar: Optional[list] = None,
) -> discord.Embed:
    embed = discord.Embed(
        title="File Scan",
        color=report.verdict.color(),
        timestamp=datetime.utcnow(),
    )
    embed.set_author(name="Aegis")

    embed.add_field(name="File", value=f"`{filename}`", inline=True)
    embed.add_field(name="Size", value=_format_size(file_size), inline=True)
    embed.add_field(name="Type", value=file_type or "Unknown", inline=True)

    score_bar = _score_bar(report.risk_score)
    embed.add_field(
        name="Score",
        value=f"**{report.risk_score}/100**\n{score_bar}",
        inline=True,
    )
    embed.add_field(name="Verdict", value=report.verdict.display(), inline=True)
    if hasattr(report, "confidence_score"):
        embed.add_field(name="Confidence", value=f"{report.confidence_score}%", inline=True)
    embed.add_field(name="Time", value=f"{duration:.2f}s", inline=True)

    if hashes:
        embed.add_field(
            name="Hashes",
            value=(
                f"MD5    `{hashes.get('md5', 'N/A')}`\n"
                f"SHA1   `{hashes.get('sha1', 'N/A')}`\n"
                f"SHA256 `{hashes.get('sha256', 'N/A')}`"
            ),
            inline=False,
        )

    if report.modules_used:
        used_lines = [_module_tag(m) for m in report.modules_used]
        embed.add_field(
            name="Engines",
            value="\n".join(used_lines[:12]) or "—",
            inline=False,
        )

    if report.detection_names:
        embed.add_field(
            name="Detections",
            value="\n".join(f"• `{d}`" for d in report.detection_names[:8]),
            inline=False,
        )

    if report.detection_reasons:
        embed.add_field(
            name="What we found",
            value="\n".join(f"• {r}" for r in report.detection_reasons[:8]),
            inline=False,
        )

    if ioc_metadata:
        ioc_lines = []
        if ioc_metadata.get("urls"):
            ioc_lines.append(f"URLs: {len(ioc_metadata['urls'])}")
        if ioc_metadata.get("ip_addresses"):
            ioc_lines.append(f"IPs: {len(ioc_metadata['ip_addresses'])}")
        if ioc_metadata.get("bitcoin_addresses"):
            ioc_lines.append(f"BTC addresses: {len(ioc_metadata['bitcoin_addresses'])}")
        if ioc_metadata.get("c2_indicators"):
            ioc_lines.append(f"C2 indicators: {len(ioc_metadata['c2_indicators'])}")
        if ioc_lines:
            embed.add_field(name="Extracted IOCs", value="\n".join(ioc_lines), inline=True)

    if fuzzy_similar:
        sim_lines = [f"• `{s['sha256'][:16]}…` ({s['similarity']}% match)" for s in fuzzy_similar[:3]]
        embed.add_field(name="Similar files in DB", value="\n".join(sim_lines), inline=False)

    if report.recommendations:
        embed.add_field(
            name="What to do",
            value="\n".join(f"• {r}" for r in report.recommendations[:3]),
            inline=False,
        )

    if scan_id:
        embed.set_footer(text=f"ID: {scan_id}")

    return embed


def build_url_scan_embed(
    report: RiskReport,
    scan_id: str,
    url: str,
    final_url: Optional[str] = None,
    redirect_count: int = 0,
    ssl_valid: Optional[bool] = None,
    duration: float = 0.0,
    domain_intel: Optional[dict] = None,
) -> discord.Embed:
    embed = discord.Embed(
        title="URL Scan",
        color=report.verdict.color(),
        timestamp=datetime.utcnow(),
    )
    embed.set_author(name="Aegis")

    display_url = url[:80] + "…" if len(url) > 80 else url
    embed.add_field(name="URL", value=f"`{display_url}`", inline=False)

    score_bar = _score_bar(report.risk_score)
    embed.add_field(
        name="Score",
        value=f"**{report.risk_score}/100**\n{score_bar}",
        inline=True,
    )
    embed.add_field(name="Verdict", value=report.verdict.display(), inline=True)
    if hasattr(report, "confidence_score"):
        embed.add_field(name="Confidence", value=f"{report.confidence_score}%", inline=True)
    embed.add_field(name="Time", value=f"{duration:.2f}s", inline=True)

    if final_url and final_url != url:
        display_final = final_url[:80] + "…" if len(final_url) > 80 else final_url
        embed.add_field(name="Resolved to", value=f"`{display_final}`", inline=False)

    if redirect_count:
        embed.add_field(name="Redirects", value=str(redirect_count), inline=True)

    if ssl_valid is not None:
        embed.add_field(name="SSL", value="Valid" if ssl_valid else "Invalid / missing", inline=True)

    if domain_intel:
        whois = domain_intel.get("whois", {})
        age_days = whois.get("age_days")
        if age_days is not None:
            embed.add_field(name="Domain age", value=f"{age_days} days", inline=True)
        registrar = whois.get("registrar")
        if registrar:
            embed.add_field(name="Registrar", value=registrar[:40], inline=True)
        dns = domain_intel.get("dns", {})
        if dns.get("a"):
            embed.add_field(name="IP", value=", ".join(dns["a"][:3]), inline=True)

    if report.modules_used:
        used_lines = [_module_tag(m) for m in report.modules_used]
        embed.add_field(name="Engines", value="\n".join(used_lines[:8]) or "—", inline=False)

    if report.detection_names:
        embed.add_field(
            name="Detections",
            value="\n".join(f"• `{d}`" for d in report.detection_names[:8]),
            inline=False,
        )

    if report.detection_reasons:
        embed.add_field(
            name="What we found",
            value="\n".join(f"• {r}" for r in report.detection_reasons[:6]),
            inline=False,
        )

    if report.recommendations:
        embed.add_field(
            name="What to do",
            value="\n".join(f"• {r}" for r in report.recommendations[:3]),
            inline=False,
        )

    if scan_id:
        embed.set_footer(text=f"ID: {scan_id}")

    return embed


def build_message_scan_embed(
    report: RiskReport,
    scan_id: str,
    message_preview: str,
    duration: float = 0.0,
) -> Optional[discord.Embed]:
    if report.verdict == Verdict.SAFE:
        return None

    embed = discord.Embed(
        title="Message Scan",
        color=report.verdict.color(),
        timestamp=datetime.utcnow(),
    )
    embed.set_author(name="Aegis")

    preview = message_preview[:200] + "…" if len(message_preview) > 200 else message_preview
    embed.add_field(name="Message", value=f"```{preview}```", inline=False)

    score_bar = _score_bar(report.risk_score)
    embed.add_field(
        name="Score",
        value=f"**{report.risk_score}/100**\n{score_bar}",
        inline=True,
    )
    embed.add_field(name="Verdict", value=report.verdict.display(), inline=True)
    if hasattr(report, "confidence_score"):
        embed.add_field(name="Confidence", value=f"{report.confidence_score}%", inline=True)

    if report.modules_used:
        embed.add_field(
            name="Engines",
            value="\n".join(_module_tag(m) for m in report.modules_used[:6]),
            inline=False,
        )

    if report.detection_names:
        embed.add_field(
            name="Detections",
            value="\n".join(f"• `{d}`" for d in report.detection_names[:8]),
            inline=False,
        )

    if report.detection_reasons:
        embed.add_field(
            name="What we found",
            value="\n".join(f"• {r}" for r in report.detection_reasons[:6]),
            inline=False,
        )

    if report.recommendations:
        embed.add_field(
            name="What to do",
            value="\n".join(f"• {r}" for r in report.recommendations[:3]),
            inline=False,
        )

    if scan_id:
        embed.set_footer(text=f"ID: {scan_id}")

    return embed


def build_stats_embed(stats: dict, guild_name: str) -> discord.Embed:
    embed = discord.Embed(
        title=f"Stats — {guild_name}",
        color=0x5865F2,
        timestamp=datetime.utcnow(),
    )
    total = stats.get("total_scans") or 0
    malicious = stats.get("malicious_count") or 0
    suspicious = stats.get("suspicious_count") or 0
    safe = stats.get("safe_count") or 0

    detection_rate = round((malicious + suspicious) / max(total, 1) * 100, 1)
    embed.add_field(name="Total scans", value=str(total), inline=True)
    embed.add_field(name="Malicious", value=str(malicious), inline=True)
    embed.add_field(name="Suspicious", value=str(suspicious), inline=True)
    embed.add_field(name="Safe", value=str(safe), inline=True)
    embed.add_field(name="Files", value=str(stats.get("files_scanned") or 0), inline=True)
    embed.add_field(name="URLs", value=str(stats.get("urls_scanned") or 0), inline=True)
    embed.add_field(name="Messages", value=str(stats.get("messages_scanned") or 0), inline=True)
    embed.add_field(name="Detection rate", value=f"{detection_rate}%", inline=True)
    avg_time = stats.get("avg_scan_time") or 0
    if avg_time:
        embed.add_field(name="Avg scan time", value=f"{avg_time:.2f}s", inline=True)
    top_detections = stats.get("top_detections", [])
    if top_detections:
        lines = [f"• `{d['name']}` × {d['count']}" for d in top_detections[:5]]
        embed.add_field(name="Top detections", value="\n".join(lines), inline=False)

    top_file_types = stats.get("top_file_types", [])
    if top_file_types:
        lines = [f"• `{ft['name'] or 'Unknown'}` × {ft['count']}" for ft in top_file_types[:5]]
        embed.add_field(name="Most scanned types", value="\n".join(lines), inline=False)

    top_users = stats.get("top_users", [])
    if top_users:
        lines = [f"• <@{u['user_id']}> — {u['scan_count']} scans" for u in top_users[:5]]
        embed.add_field(name="Most active users", value="\n".join(lines), inline=False)

    embed.set_footer(text="Aegis")
    return embed


def build_global_stats_embed(stats: dict, bot) -> discord.Embed:
    embed = discord.Embed(
        title="Global Stats",
        color=0x5865F2,
        timestamp=datetime.utcnow(),
    )
    total = stats.get("total_scans") or 0
    malicious = stats.get("malicious_count") or 0
    suspicious = stats.get("suspicious_count") or 0
    safe = stats.get("safe_count") or 0

    detection_rate = round((malicious + suspicious) / max(total, 1) * 100, 1)
    embed.add_field(name="Total scans", value=str(total), inline=True)
    embed.add_field(name="Malicious", value=str(malicious), inline=True)
    embed.add_field(name="Suspicious", value=str(suspicious), inline=True)
    embed.add_field(name="Safe", value=str(safe), inline=True)
    embed.add_field(name="Files", value=str(stats.get("files_scanned") or 0), inline=True)
    embed.add_field(name="URLs", value=str(stats.get("urls_scanned") or 0), inline=True)
    embed.add_field(name="Messages", value=str(stats.get("messages_scanned") or 0), inline=True)
    embed.add_field(name="Detection rate", value=f"{detection_rate}%", inline=True)
    avg_time = stats.get("avg_scan_time") or 0
    if avg_time:
        embed.add_field(name="Avg scan time", value=f"{avg_time:.2f}s", inline=True)

    top_detections = stats.get("top_detections", [])
    if top_detections:
        lines = [f"• `{d['name']}` × {d['count']}" for d in top_detections[:5]]
        embed.add_field(name="Top detections", value="\n".join(lines), inline=False)

    top_file_types = stats.get("top_file_types", [])
    if top_file_types:
        lines = [f"• `{ft['name'] or 'Unknown'}` × {ft['count']}" for ft in top_file_types[:5]]
        embed.add_field(name="Most scanned types", value="\n".join(lines), inline=False)

    top_servers = stats.get("top_servers", [])
    if top_servers:
        server_lines = []
        for s in top_servers[:5]:
            guild_id = int(s["guild_id"])
            guild = bot.get_guild(guild_id)
            gname = guild.name if guild else f"Server {guild_id}"
            server_lines.append(f"• **{gname}** — {s['scans']} scans")
        embed.add_field(name="Most active servers", value="\n".join(server_lines), inline=False)

    top_users = stats.get("top_users", [])
    if top_users:
        lines = [f"• <@{u['user_id']}> — {u['scan_count']} scans" for u in top_users[:5]]
        embed.add_field(name="Most active users", value="\n".join(lines), inline=False)

    embed.set_footer(text="Aegis")
    return embed


def build_history_embed(history: list, guild_name: str) -> discord.Embed:
    embed = discord.Embed(
        title=f"Scan history — {guild_name}",
        color=0x5865F2,
        timestamp=datetime.utcnow(),
    )
    if not history:
        embed.description = "Nothing scanned yet."
        return embed

    lines = []
    for entry in history[:15]:
        verdict = entry.get("verdict", "unknown")
        target = entry.get("target_ref", "N/A")[:28]
        target_type = entry.get("target_type", "?")
        scanned_at = entry.get("scanned_at", "")[:16]
        score = entry.get("risk_score", 0)
        lines.append(f"`{scanned_at}` **{verdict.upper()}** [{target_type}] `{target}` ({score}/100)")

    embed.description = "\n".join(lines)
    embed.set_footer(text="Aegis")
    return embed


def build_previous_scan_embed(scan: dict) -> discord.Embed:
    import json as _json
    verdict = scan.get("verdict", "unknown")
    score = scan.get("risk_score", 0)
    embed = discord.Embed(
        title=f"Scan result — {scan.get('target_type', '?').title()}",
        color=_verdict_color(verdict),
        timestamp=datetime.utcnow(),
    )
    embed.add_field(name="Score", value=f"**{score}/100**\n{_score_bar(score)}", inline=True)
    embed.add_field(name="Verdict", value=verdict.upper(), inline=True)
    embed.add_field(name="Scanned at", value=scan.get("scanned_at", "N/A")[:19], inline=True)
    embed.add_field(name="Target", value=f"`{scan.get('target_ref', 'N/A')[:60]}`", inline=False)
    detection_names = _json.loads(scan.get("detection_names", "[]"))
    if detection_names:
        embed.add_field(name="Detections", value="\n".join(f"• `{d}`" for d in detection_names[:8]), inline=False)
    detection_reasons = _json.loads(scan.get("detection_reasons", "[]"))
    if detection_reasons:
        embed.add_field(name="What we found", value="\n".join(f"• {r}" for r in detection_reasons[:6]), inline=False)
    modules_used = _json.loads(scan.get("modules_used", "[]"))
    if modules_used:
        embed.add_field(name="Engines", value=", ".join(modules_used), inline=False)
    embed.set_footer(text=f"ID: {scan.get('scan_id', 'N/A')}")
    return embed


def build_hash_compare_embed(hash1: str, hash2: str, similarity: Optional[int], meta1: dict, meta2: dict) -> discord.Embed:
    embed = discord.Embed(
        title="Hash comparison",
        color=0x9B59B6 if similarity and similarity >= 70 else 0x5865F2,
        timestamp=datetime.utcnow(),
    )
    embed.add_field(name="Hash A", value=f"`{hash1}`", inline=False)
    embed.add_field(name="Hash B", value=f"`{hash2}`", inline=False)

    if similarity is not None:
        bar = _score_bar(similarity)
        verdict = "Likely the same file" if similarity >= 70 else ("Possibly related" if similarity >= 40 else "Different files")
        embed.add_field(name="Fuzzy similarity", value=f"**{similarity}%**\n{bar}\n{verdict}", inline=False)
    else:
        embed.add_field(name="Fuzzy similarity", value="Not available — comparing metadata only", inline=False)

    if meta1:
        embed.add_field(
            name="File A",
            value=f"Name: `{meta1.get('filename','N/A')}`\nType: {meta1.get('file_type','N/A')}\nSize: {_format_size(meta1.get('file_size',0))}\nLast verdict: {meta1.get('verdict','N/A').upper()}",
            inline=True,
        )
    if meta2:
        embed.add_field(
            name="File B",
            value=f"Name: `{meta2.get('filename','N/A')}`\nType: {meta2.get('file_type','N/A')}\nSize: {_format_size(meta2.get('file_size',0))}\nLast verdict: {meta2.get('verdict','N/A').upper()}",
            inline=True,
        )

    embed.set_footer(text="Aegis")
    return embed


def build_quarantine_alert_embed(
    username: str,
    user_id: str,
    channel_id: str,
    verdict: str,
    risk_score: int,
    detection_reasons: list,
    scan_id: str,
) -> discord.Embed:
    embed = discord.Embed(
        title="Message removed",
        description=f"A message from <@{user_id}> in <#{channel_id}> was flagged and removed.",
        color=0xFF0000,
        timestamp=datetime.utcnow(),
    )
    embed.add_field(name="User", value=f"{username} (`{user_id}`)", inline=True)
    embed.add_field(name="Score", value=f"**{risk_score}/100**", inline=True)
    embed.add_field(name="Verdict", value=verdict.upper(), inline=True)
    if detection_reasons:
        embed.add_field(name="Why", value="\n".join(f"• {r}" for r in detection_reasons[:5]), inline=False)
    embed.set_footer(text=f"ID: {scan_id}")
    return embed


def build_error_embed(title: str, description: str) -> discord.Embed:
    return discord.Embed(title=title, description=description, color=0x95A5A6)


def build_info_embed() -> discord.Embed:
    embed = discord.Embed(
        title="Aegis",
        description=(
            "Scans files, URLs, images, archives, executables, scripts, and messages "
            "for malware, phishing, and social engineering. Runs automatically in the background."
        ),
        color=0x5865F2,
        timestamp=datetime.utcnow(),
    )

    embed.add_field(
        name="Commands",
        value=(
            "`/scan file` · `/scan url` · `/scan message`\n"
            "`/lookup sha256` · `/scan view` · `/hash compare`\n"
            "`/history` · `/stats` · `/report`"
        ),
        inline=False,
    )
    embed.add_field(
        name="Admin",
        value="`/configure` · `/intel add` · `/intel list` · `/whitelist`",
        inline=False,
    )
    embed.set_footer(text="Aegis")
    return embed


def _score_bar(score: int) -> str:
    filled = score // 10
    empty = 10 - filled
    bar = "█" * filled + "░" * empty
    return f"`[{bar}]`"


def _format_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _verdict_color(verdict: str) -> int:
    colors = {
        "safe": 0x2ECC71,
        "low_risk": 0xF1C40F,
        "suspicious": 0xE67E22,
        "high_risk": 0xD35400,
        "malicious": 0xE74C3C,
        "critical": 0x8B0000,
    }
    return colors.get(verdict, 0x5865F2)
