import json
import time
from typing import Optional
import config.settings as settings

import discord
from discord import app_commands
from discord.ext import commands

from bot.embeds import (
    build_file_scan_embed,
    build_url_scan_embed,
    build_message_scan_embed,
    build_error_embed,
    build_history_embed,
    build_previous_scan_embed,
    build_hash_compare_embed,
)
from utils.logging_setup import get_logger

logger = get_logger("bot.cogs.scanner")


class ScannerCog(commands.Cog):
    def __init__(self, bot) -> None:
        self.bot = bot

    scan_group = app_commands.Group(name="scan", description="Scan a file, URL, or message")

    @scan_group.command(name="file", description="Scan an uploaded file for threats")
    @app_commands.describe(file="The file to scan")
    async def scan_file(self, interaction: discord.Interaction, file: discord.Attachment) -> None:
        await interaction.response.defer(ephemeral=False, thinking=True)
        start = time.monotonic()
        guild_id = str(interaction.guild_id) if interaction.guild_id else None
        server_cfg = self.bot.repository.upsert_server(guild_id) if guild_id else {}

        max_size = settings.MAX_FILE_SIZE_BYTES
        if file.size > max_size:
            await interaction.followup.send(
                embed=build_error_embed("File Too Large", f"File exceeds the server limit of {max_size // 1024 // 1024}MB."),
                ephemeral=True,
            )
            return

        try:
            data = await file.read()
        except Exception as exc:
            await interaction.followup.send(
                embed=build_error_embed("Download Failed", f"Could not read the attachment: {exc}"),
                ephemeral=True,
            )
            return

        report, scan_id = await self.bot.orchestrator.scan_file_bytes(
            data=data,
            filename=file.filename,
            guild_id=guild_id,
            channel_id=str(interaction.channel_id) if interaction.channel_id else None,
            user_id=str(interaction.user.id),
        )

        db_result = self.bot.repository.get_scan_by_id(scan_id) if scan_id else None
        raw_report = json.loads(db_result["raw_report"]) if db_result else {}
        hashes = raw_report.get("hashes", {})
        file_info = raw_report.get("file_info", {})
        ioc_meta = raw_report.get("ioc", {})
        fuzzy_similar = raw_report.get("fuzzy_similar", [])
        duration = time.monotonic() - start

        embed = build_file_scan_embed(
            report=report,
            scan_id=scan_id,
            filename=file.filename,
            file_size=file.size,
            file_type=file_info.get("type", "Unknown"),
            hashes=hashes,
            duration=duration,
            ioc_metadata=ioc_meta,
            fuzzy_similar=fuzzy_similar,
        )
        await interaction.followup.send(embed=embed)

        if guild_id and server_cfg:
            await self.bot._log_to_channel(interaction.guild, server_cfg, embed)

        self.bot.repository.upsert_user(str(interaction.user.id), str(interaction.user.name))
        self.bot.repository.increment_user_scan(
            str(interaction.user.id),
            report.verdict.value in ("malicious", "critical", "suspicious"),
        )

    @scan_group.command(name="url", description="Scan a URL for threats")
    @app_commands.describe(url="The URL to scan")
    async def scan_url(self, interaction: discord.Interaction, url: str) -> None:
        await interaction.response.defer(ephemeral=False, thinking=True)
        start = time.monotonic()
        guild_id = str(interaction.guild_id) if interaction.guild_id else None

        if not url.startswith(("http://", "https://")):
            await interaction.followup.send(
                embed=build_error_embed("Invalid URL", "Only HTTP and HTTPS URLs are supported."),
                ephemeral=True,
            )
            return

        result = await self.bot.orchestrator.scan_url_text(
            url=url,
            guild_id=guild_id,
            channel_id=str(interaction.channel_id) if interaction.channel_id else None,
            user_id=str(interaction.user.id),
        )
        report, scan_id, domain_intel = result if len(result) == 3 else (*result, {})
        duration = time.monotonic() - start

        db_result = self.bot.repository.get_scan_by_id(scan_id) if scan_id else None
        raw_report = json.loads(db_result["raw_report"]) if db_result else {}

        embed = build_url_scan_embed(
            report=report,
            scan_id=scan_id,
            url=url,
            final_url=raw_report.get("final_url"),
            redirect_count=len(raw_report.get("redirect_chain", [])) - 1,
            ssl_valid=raw_report.get("ssl_valid"),
            duration=duration,
            domain_intel=domain_intel,
        )
        await interaction.followup.send(embed=embed)

    @scan_group.command(name="message", description="Scan a message for scams or social engineering")
    @app_commands.describe(text="The message text to scan")
    async def scan_message_cmd(self, interaction: discord.Interaction, text: str) -> None:
        await interaction.response.defer(ephemeral=False, thinking=True)
        guild_id = str(interaction.guild_id) if interaction.guild_id else None

        report, scan_id = await self.bot.orchestrator.scan_message_text(
            text=text,
            guild_id=guild_id,
            channel_id=str(interaction.channel_id) if interaction.channel_id else None,
            user_id=str(interaction.user.id),
        )

        embed = build_message_scan_embed(report=report, scan_id=scan_id, message_preview=text)
        if embed is None:
            embed = discord.Embed(
                title="✅ Message Scan — No Threats Detected",
                description="No scam patterns were detected in this message.",
                color=0x2ECC71,
            )
        await interaction.followup.send(embed=embed)

    @scan_group.command(name="view", description="View details of a previous scan by scan ID")
    @app_commands.describe(scan_id="The scan ID to look up")
    async def scan_view(self, interaction: discord.Interaction, scan_id: str) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)
        scan = self.bot.repository.get_scan_by_id(scan_id.strip())
        if not scan:
            await interaction.followup.send(
                embed=build_error_embed("Not Found", f"No scan found with ID: `{scan_id}`"),
                ephemeral=True,
            )
            return
        embed = build_previous_scan_embed(scan)
        await interaction.followup.send(embed=embed, ephemeral=True)

    hash_group = app_commands.Group(name="hash", description="Hash lookup and comparison tools")

    @hash_group.command(name="lookup", description="Look up a SHA256 hash in the scan database")
    @app_commands.describe(sha256="The SHA256 hash to look up")
    async def hash_lookup(self, interaction: discord.Interaction, sha256: str) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)
        sha256 = sha256.strip().lower()
        if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
            await interaction.followup.send(
                embed=build_error_embed("Invalid Hash", "Please provide a valid 64-character SHA256 hash."),
                ephemeral=True,
            )
            return

        from intelligence.local_db import is_malware_hash, is_token_grabber_hash, is_whitelisted_hash

        file_entry = self.bot.repository.get_file_by_sha256(sha256)
        cached_scan = self.bot.repository.get_cached_scan_by_sha256(sha256)

        embed = discord.Embed(title="🔍 Hash Lookup Result", color=0x5865F2)
        embed.add_field(name="SHA256", value=f"`{sha256}`", inline=False)

        intel_flags = []
        if is_malware_hash(sha256):
            intel_flags.append("🔴 Known Malware (local intel DB)")
        if is_token_grabber_hash(sha256):
            intel_flags.append("💀 Known Token Grabber (local intel DB)")
        if is_whitelisted_hash(sha256):
            intel_flags.append("✅ Whitelisted (local intel DB)")
        if intel_flags:
            embed.add_field(name="🎯 Threat Intelligence", value="\n".join(intel_flags), inline=False)

        if file_entry:
            from bot.embeds import _format_size
            embed.add_field(name="📁 Filename", value=file_entry.get("filename", "N/A"), inline=True)
            embed.add_field(name="📏 Size", value=_format_size(file_entry.get("file_size", 0)), inline=True)
            embed.add_field(name="🗂️ Type", value=file_entry.get("file_type", "N/A"), inline=True)
            embed.add_field(name="MD5", value=f"`{file_entry.get('md5', 'N/A')}`", inline=False)
            embed.add_field(name="SHA1", value=f"`{file_entry.get('sha1', 'N/A')}`", inline=False)
            embed.add_field(name="📅 First Seen", value=file_entry.get("first_seen", "N/A")[:19], inline=True)
            embed.add_field(name="🔢 Scan Count", value=str(file_entry.get("scan_count", 0)), inline=True)
            if file_entry.get("fuzzy_hash"):
                embed.add_field(name="🔗 Fuzzy Hash", value=f"`{file_entry['fuzzy_hash'][:40]}…`", inline=False)

        if cached_scan:
            embed.add_field(name="⚖️ Last Verdict", value=cached_scan["verdict"].upper(), inline=True)
            embed.add_field(name="🎯 Risk Score", value=str(cached_scan.get("risk_score", 0)) + "/100", inline=True)
            names = json.loads(cached_scan.get("detection_names", "[]"))
            if names:
                embed.add_field(name="⚠️ Detections", value="\n".join(f"• `{n}`" for n in names[:5]), inline=False)

        if not file_entry and not cached_scan and not intel_flags:
            embed.description = "No records found for this hash."

        embed.set_footer(text="Aegis • Hash Lookup")
        await interaction.followup.send(embed=embed, ephemeral=True)

    @hash_group.command(name="compare", description="Compare two SHA256 hashes using fuzzy matching")
    @app_commands.describe(hash_a="First SHA256 hash", hash_b="Second SHA256 hash")
    async def hash_compare(self, interaction: discord.Interaction, hash_a: str, hash_b: str) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)

        hash_a = hash_a.strip().lower()
        hash_b = hash_b.strip().lower()

        for h in (hash_a, hash_b):
            if len(h) != 64 or not all(c in "0123456789abcdef" for c in h):
                await interaction.followup.send(
                    embed=build_error_embed("Invalid Hash", f"Invalid SHA256 hash: `{h}`"),
                    ephemeral=True,
                )
                return

        meta1 = {}
        meta2 = {}
        file1 = self.bot.repository.get_file_by_sha256(hash_a)
        file2 = self.bot.repository.get_file_by_sha256(hash_b)
        if file1:
            meta1 = dict(file1)
            scan1 = self.bot.repository.get_cached_scan_by_sha256(hash_a)
            if scan1:
                meta1["verdict"] = scan1.get("verdict", "unknown")
        if file2:
            meta2 = dict(file2)
            scan2 = self.bot.repository.get_cached_scan_by_sha256(hash_b)
            if scan2:
                meta2["verdict"] = scan2.get("verdict", "unknown")

        fuzzy1 = file1.get("fuzzy_hash") if file1 else None
        fuzzy2 = file2.get("fuzzy_hash") if file2 else None

        similarity = None
        if fuzzy1 and fuzzy2:
            from scanner.fuzzy.hasher import compare_fuzzy_hashes
            similarity = compare_fuzzy_hashes(fuzzy1, fuzzy2)

        embed = build_hash_compare_embed(hash_a, hash_b, similarity, meta1, meta2)
        await interaction.followup.send(embed=embed, ephemeral=True)

    @app_commands.command(name="history", description="View recent scan history for this server")
    async def scan_history(self, interaction: discord.Interaction) -> None:
        if not interaction.guild_id:
            await interaction.response.send_message("This command must be used in a server.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        history = self.bot.repository.get_scan_history(str(interaction.guild_id))
        embed = build_history_embed(history, interaction.guild.name)
        await interaction.followup.send(embed=embed, ephemeral=True)

    @app_commands.command(name="stats", description="View scan statistics")
    @app_commands.describe(scope="Whether to view statistics for this server or globally")
    @app_commands.choices(scope=[
        app_commands.Choice(name="This Server", value="guild"),
        app_commands.Choice(name="Global", value="global"),
    ])
    async def stats(self, interaction: discord.Interaction, scope: Optional[app_commands.Choice[str]] = None) -> None:
        await interaction.response.defer(ephemeral=False, thinking=True)
        from bot.embeds import build_stats_embed, build_global_stats_embed

        is_global = scope and scope.value == "global"

        if is_global:
            stats = self.bot.repository.get_global_stats()
            embed = build_global_stats_embed(stats, self.bot)
        else:
            if not interaction.guild_id:
                await interaction.followup.send("❌ Server statistics must be run inside a server.", ephemeral=True)
                return
            stats = self.bot.repository.get_guild_stats(str(interaction.guild_id))
            embed = build_stats_embed(stats, interaction.guild.name)

        await interaction.followup.send(embed=embed)

    @app_commands.command(name="report", description="Report a false positive or false negative scan result")
    @app_commands.describe(
        scan_id="The scan ID to report",
        report_type="Type of report",
        reason="Your reason for the report",
    )
    @app_commands.choices(report_type=[
        app_commands.Choice(name="False Positive (clean file detected as threat)", value="false_positive"),
        app_commands.Choice(name="False Negative (threat not detected)", value="false_negative"),
    ])
    async def report(
        self,
        interaction: discord.Interaction,
        scan_id: str,
        report_type: app_commands.Choice[str],
        reason: str,
    ) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild_id = str(interaction.guild_id) if interaction.guild_id else None

        scan = self.bot.repository.get_scan_by_id(scan_id.strip())
        if not scan:
            await interaction.followup.send(
                embed=build_error_embed("Not Found", f"No scan found with ID: `{scan_id}`"),
                ephemeral=True,
            )
            return

        if report_type.value == "false_positive":
            self.bot.repository.report_false_positive(
                scan_id=scan_id.strip(),
                reported_by=str(interaction.user.id),
                guild_id=guild_id,
                reason=reason,
            )
        else:
            self.bot.repository.report_false_negative(
                target_ref=scan["target_ref"],
                target_type=scan["target_type"],
                reported_by=str(interaction.user.id),
                guild_id=guild_id,
                reason=reason,
            )

        embed = discord.Embed(
            title="✅ Report Submitted",
            description=f"Your **{report_type.name}** report for scan `{scan_id}` has been recorded. Thank you for improving Aegis.",
            color=0x2ECC71,
        )
        await interaction.followup.send(embed=embed, ephemeral=True)
