import asyncio
import json
import re
import time

import discord
from discord.ext import commands, tasks

from utils.logging_setup import get_logger
import config.settings as settings

logger = get_logger("bot.client")

URL_PATTERN = re.compile(r"https?://[^\s<>\"]+", re.I)


class AegisBot(commands.Bot):
    def __init__(self, repository, cache, temp_storage, orchestrator) -> None:
        intents = discord.Intents.default()
        intents.message_content = True
        intents.guilds = True
        intents.members = False

        super().__init__(
            command_prefix=commands.when_mentioned,
            intents=intents,
            application_id=settings.DISCORD_APPLICATION_ID or None,
            help_command=None,
        )

        self.repository = repository
        self.cache = cache
        self.temp_storage = temp_storage
        self.orchestrator = orchestrator
        self._rate_tracker: dict[str, list[float]] = {}

    async def setup_hook(self) -> None:
        from bot.cogs.scanner_cog import ScannerCog
        from bot.cogs.config_cog import ConfigCog
        from bot.cogs.info_cog import InfoCog
        from bot.cogs.intel_cog import IntelCog

        await self.add_cog(ScannerCog(self))
        await self.add_cog(ConfigCog(self))
        await self.add_cog(InfoCog(self))
        await self.add_cog(IntelCog(self))

        await self.tree.sync()
        self.cleanup_task.start()
        logger.info("Aegis bot setup complete — slash commands synced")

    async def on_ready(self) -> None:
        logger.info("Aegis online as %s (ID: %s)", self.user, self.user.id)
        await self.change_presence(
            activity=discord.Activity(
                type=discord.ActivityType.watching,
                name="for threats | /help",
            )
        )

    async def on_guild_join(self, guild: discord.Guild) -> None:
        self.repository.upsert_server(str(guild.id))
        logger.info("Joined guild: %s (ID: %s)", guild.name, guild.id)

    async def on_message(self, message: discord.Message) -> None:
        if message.author.bot:
            return
        if message.guild is None:
            return
        await self._process_guild_message(message, is_edit=False)
        await self.process_commands(message)

    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        if after.author.bot or after.guild is None:
            return
        if before.content == after.content and before.attachments == after.attachments:
            return

        guild_id = str(after.guild.id)
        server_cfg = self.repository.upsert_server(guild_id)
        if not server_cfg.get("scan_edited_messages", 1):
            return

        await self._process_guild_message(after, is_edit=True)

    async def _process_guild_message(self, message: discord.Message, is_edit: bool = False) -> None:
        guild_id = str(message.guild.id)
        server_cfg = self.repository.upsert_server(guild_id)

        if not server_cfg.get("auto_scan", 1):
            return

        ignored_channels = _parse_json_list(server_cfg.get("ignored_channels", "[]"))
        if str(message.channel.id) in ignored_channels:
            return

        if message.author.roles:
            ignored_roles = _parse_json_list(server_cfg.get("ignored_roles", "[]"))
            if any(str(r.id) in ignored_roles for r in message.author.roles):
                return
            whitelisted_roles = _parse_json_list(server_cfg.get("whitelisted_roles", "[]"))
            if any(str(r.id) in whitelisted_roles for r in message.author.roles):
                return

        cooldown = settings.DEFAULT_COOLDOWN_SECONDS
        max_scans = server_cfg.get("rate_limit_scans", settings.DEFAULT_RATE_LIMIT_SCANS)
        window = server_cfg.get("rate_limit_window", settings.DEFAULT_RATE_LIMIT_WINDOW)

        if not self._check_rate_limit(
            f"{guild_id}:{message.author.id}",
            cooldown,
            max_scans,
            window,
        ):
            return

        self.repository.upsert_user(
            str(message.author.id),
            str(message.author.name),
            getattr(message.author, "discriminator", "0"),
        )

        scan_tasks = []

        attachments_to_scan = list(message.attachments)
        contents_to_scan = []
        if message.content:
            contents_to_scan.append(message.content)

        if hasattr(message, "message_snapshots") and message.message_snapshots:
            for snapshot in message.message_snapshots:
                if snapshot.attachments:
                    attachments_to_scan.extend(snapshot.attachments)
                if snapshot.content:
                    contents_to_scan.append(snapshot.content)

        for attachment in attachments_to_scan:
            max_size = settings.MAX_FILE_SIZE_BYTES
            if attachment.size > max_size:
                continue
            blocked = _parse_json_list(server_cfg.get("blocked_types", "[]"))
            ext = attachment.filename.rsplit(".", 1)[-1].lower() if "." in attachment.filename else ""
            if blocked and ext in blocked:
                from scanner.risk.engine import RiskReport, Verdict
                report = RiskReport(
                    verdict=Verdict.CRITICAL,
                    risk_score=100,
                    detection_names=["ServerSettings:BlockedFileType"],
                    detection_reasons=[f"File extension '.{ext}' is blocked on this server"],
                    modules_used=["server_settings"],
                    recommendations=["Do not upload blocked file types."],
                    module_results=[],
                )
                from bot.embeds import build_file_scan_embed
                embed = build_file_scan_embed(
                    report=report,
                    scan_id="",
                    filename=attachment.filename,
                    file_size=attachment.size,
                    file_type="Blocked",
                    hashes={},
                )
                bot_msg = await message.channel.send(embed=embed, reference=message)
                await self._take_action(message, report, "", server_cfg, bot_message=bot_msg)
                await self._log_to_channel(message.guild, server_cfg, embed)
                continue

            allowed = _parse_json_list(server_cfg.get("allowed_types", "[]"))
            if allowed and ext not in allowed:
                from scanner.risk.engine import RiskReport, Verdict
                report = RiskReport(
                    verdict=Verdict.CRITICAL,
                    risk_score=100,
                    detection_names=["ServerSettings:DisallowedFileType"],
                    detection_reasons=[f"File extension '.{ext}' is not in the allowed list for this server"],
                    modules_used=["server_settings"],
                    recommendations=["Only upload allowed file types."],
                    module_results=[],
                )
                from bot.embeds import build_file_scan_embed
                embed = build_file_scan_embed(
                    report=report,
                    scan_id="",
                    filename=attachment.filename,
                    file_size=attachment.size,
                    file_type="Not Allowed",
                    hashes={},
                )
                bot_msg = await message.channel.send(embed=embed, reference=message)
                await self._take_action(message, report, "", server_cfg, bot_message=bot_msg)
                await self._log_to_channel(message.guild, server_cfg, embed)
                continue

            scan_tasks.append(self._handle_attachment(message, attachment, server_cfg))

        urls = []
        for content in contents_to_scan:
            urls.extend(URL_PATTERN.findall(content))

        for url in urls[:5]:
            scan_tasks.append(self._handle_url(message, url, server_cfg))

        for content in contents_to_scan:
            if content and len(content) > 20:
                scan_tasks.append(self._handle_message_text(message, server_cfg, text=content))

        if scan_tasks:
            await asyncio.gather(*scan_tasks, return_exceptions=True)

    async def _handle_attachment(
        self,
        message: discord.Message,
        attachment: discord.Attachment,
        server_cfg: dict,
    ) -> None:
        status_msg = None
        try:
            status_msg = await message.reply("Scanning...")
            data = await attachment.read()
            start_time = time.monotonic()
            report, scan_id = await self.orchestrator.scan_file_bytes(
                data=data,
                filename=attachment.filename,
                guild_id=str(message.guild.id),
                channel_id=str(message.channel.id),
                user_id=str(message.author.id),
                max_file_size=settings.MAX_FILE_SIZE_BYTES,
            )
            duration = time.monotonic() - start_time

            from bot.embeds import build_file_scan_embed

            raw_report = {}
            if scan_id:
                db_result = self.repository.get_scan_by_id(scan_id)
                if db_result:
                    raw_report = json.loads(db_result.get("raw_report", "{}"))

            hashes = raw_report.get("hashes", {})
            file_info = raw_report.get("file_info", {})
            ioc_meta = raw_report.get("ioc", {})
            fuzzy_similar = raw_report.get("fuzzy_similar", [])

            embed = build_file_scan_embed(
                report=report,
                scan_id=scan_id,
                filename=attachment.filename,
                file_size=attachment.size,
                file_type=file_info.get("type", "Unknown"),
                hashes=hashes,
                duration=duration,
                ioc_metadata=ioc_meta,
                fuzzy_similar=fuzzy_similar,
            )

            await status_msg.edit(content=None, embed=embed)

            threshold = server_cfg.get("risk_threshold", "suspicious")
            if _exceeds_threshold(report.verdict.value, threshold):
                await self._take_action(message, report, scan_id, server_cfg, bot_message=status_msg)

            await self._log_to_channel(message.guild, server_cfg, embed)
            self.repository.increment_user_scan(
                str(message.author.id),
                report.verdict.value in ("malicious", "critical", "suspicious"),
            )

        except Exception as exc:
            logger.error("Attachment scan error: %s", exc, exc_info=True)

    async def _handle_url(
        self,
        message: discord.Message,
        url: str,
        server_cfg: dict,
    ) -> None:
        try:
            start_time = time.monotonic()
            result = await self.orchestrator.scan_url_text(
                url=url,
                guild_id=str(message.guild.id),
                channel_id=str(message.channel.id),
                user_id=str(message.author.id),
            )
            duration = time.monotonic() - start_time
            report, scan_id, domain_intel = result if len(result) == 3 else (*result, {})

            from scanner.risk.engine import Verdict
            if report.verdict in (Verdict.SAFE, Verdict.LOW_RISK):
                return

            from bot.embeds import build_url_scan_embed
            raw_report = {}
            if scan_id:
                db_result = self.repository.get_scan_by_id(scan_id)
                if db_result:
                    raw_report = json.loads(db_result.get("raw_report", "{}"))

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
            bot_msg = await message.channel.send(embed=embed, reference=message)

            threshold = server_cfg.get("risk_threshold", "suspicious")
            if _exceeds_threshold(report.verdict.value, threshold):
                await self._take_action(message, report, scan_id, server_cfg, bot_message=bot_msg)

            await self._log_to_channel(message.guild, server_cfg, embed)

        except Exception as exc:
            logger.error("URL scan error: %s", exc, exc_info=True)

    async def _handle_message_text(
        self,
        message: discord.Message,
        server_cfg: dict,
        text: str = None,
    ) -> None:
        try:
            if text is None:
                text = message.content
            start_time = time.monotonic()
            report, scan_id = await self.orchestrator.scan_message_text(
                text=text,
                guild_id=str(message.guild.id),
                channel_id=str(message.channel.id),
                user_id=str(message.author.id),
            )
            duration = time.monotonic() - start_time

            from scanner.risk.engine import Verdict
            if report.verdict in (Verdict.SAFE, Verdict.LOW_RISK):
                return

            from bot.embeds import build_message_scan_embed
            embed = build_message_scan_embed(
                report=report,
                scan_id=scan_id,
                message_preview=text,
                duration=duration,
            )
            if embed is None:
                return

            bot_msg = await message.channel.send(embed=embed, reference=message)

            threshold = server_cfg.get("risk_threshold", "suspicious")
            if _exceeds_threshold(report.verdict.value, threshold):
                await self._take_action(message, report, scan_id, server_cfg, bot_message=bot_msg)

            await self._log_to_channel(message.guild, server_cfg, embed)

        except Exception as exc:
            logger.error("Message scan error: %s", exc, exc_info=True)

    async def _take_action(
        self,
        message: discord.Message,
        report,
        scan_id: str,
        server_cfg: dict,
        bot_message: discord.Message = None,
    ) -> None:
        guild_id = str(message.guild.id)
        auto_delete = server_cfg.get("auto_delete", 0)
        quarantine_ch_id = server_cfg.get("quarantine_channel_id")

        deleted = False
        if auto_delete or report.risk_score >= 90:
            try:
                await message.delete()
                logger.info("Auto-deleted message %s in guild %s (verdict=%s)", message.id, guild_id, report.verdict.value)
                deleted = True
            except discord.Forbidden:
                logger.warning("No permission to delete message %s in guild %s", message.id, guild_id)
            except discord.NotFound:
                pass

        if deleted and report.risk_score >= 90:
            try:
                attachments = list(message.attachments)
                if hasattr(message, "message_snapshots") and message.message_snapshots:
                    for snapshot in message.message_snapshots:
                        if snapshot.attachments:
                            attachments.extend(snapshot.attachments)
                if attachments:
                    filenames = ", ".join(f"`{a.filename}`" for a in attachments)
                    await message.channel.send(f"⚠️ {filenames} was deleted for being too dangerous.")
                else:
                    await message.channel.send("⚠️ Message content was deleted for being too dangerous.")
            except Exception:
                pass

        if quarantine_ch_id:
            try:
                quarantine_ch = message.guild.get_channel(int(quarantine_ch_id))
                if quarantine_ch:
                    from bot.embeds import build_quarantine_alert_embed
                    mod_role_id = server_cfg.get("moderator_role_id")
                    mention = f"<@&{mod_role_id}> " if mod_role_id else ""
                    embed = build_quarantine_alert_embed(
                        username=str(message.author),
                        user_id=str(message.author.id),
                        channel_id=str(message.channel.id),
                        verdict=report.verdict.value,
                        risk_score=report.risk_score,
                        detection_reasons=report.detection_reasons,
                        scan_id=scan_id,
                    )
                    await quarantine_ch.send(content=mention if mention else None, embed=embed)
                    self.repository.quarantine_message(
                        guild_id=guild_id,
                        channel_id=str(message.channel.id),
                        message_id=str(message.id),
                        user_id=str(message.author.id),
                        content_preview=message.content[:200],
                        scan_id=scan_id,
                        verdict=report.verdict.value,
                        risk_score=report.risk_score,
                    )
            except Exception as exc:
                logger.error("Quarantine error: %s", exc)

        elif mod_role_id := server_cfg.get("moderator_role_id"):
            try:
                log_ch_id = server_cfg.get("log_channel_id")
                if log_ch_id:
                    log_ch = message.guild.get_channel(int(log_ch_id))
                    if log_ch:
                        await log_ch.send(
                            content=f"<@&{mod_role_id}> — threat detected in <#{message.channel.id}> from <@{message.author.id}>",
                        )
            except Exception:
                pass

    async def _log_to_channel(
        self,
        guild: discord.Guild,
        server_cfg: dict,
        embed: discord.Embed,
    ) -> None:
        log_channel_id = server_cfg.get("log_channel_id")
        if not log_channel_id:
            return
        try:
            channel = guild.get_channel(int(log_channel_id))
            if channel:
                await channel.send(embed=embed)
        except Exception:
            pass

    def _check_rate_limit(self, key: str, cooldown: int, max_scans: int, window: int) -> bool:
        now = time.monotonic()
        timestamps = self._rate_tracker.get(key, [])
        if timestamps:
            if now - timestamps[-1] < cooldown:
                return False
        timestamps = [t for t in timestamps if now - t < window]
        if len(timestamps) >= max_scans:
            self._rate_tracker[key] = timestamps
            return False
        timestamps.append(now)
        self._rate_tracker[key] = timestamps
        return True

    @tasks.loop(hours=1)
    async def cleanup_task(self) -> None:
        deleted = await self.temp_storage.cleanup_stale(max_age_seconds=3600)
        if deleted:
            logger.info("Cleaned up %d stale temp files", deleted)

    @cleanup_task.before_loop
    async def before_cleanup(self) -> None:
        await self.wait_until_ready()

    async def on_application_command_error(
        self, interaction: discord.Interaction, error: discord.app_commands.AppCommandError
    ) -> None:
        logger.error("Slash command error: %s", error, exc_info=True)
        if interaction.response.is_done():
            await interaction.followup.send(f"An error occurred: {error}", ephemeral=True)
        else:
            await interaction.response.send_message(f"An error occurred: {error}", ephemeral=True)


def _parse_json_list(value) -> list:
    if isinstance(value, list):
        return value
    try:
        return json.loads(value or "[]")
    except Exception:
        return []


def _exceeds_threshold(verdict: str, threshold: str) -> bool:
    order = ["safe", "low_risk", "suspicious", "malicious", "critical"]
    try:
        return order.index(verdict) >= order.index(threshold)
    except ValueError:
        return False
