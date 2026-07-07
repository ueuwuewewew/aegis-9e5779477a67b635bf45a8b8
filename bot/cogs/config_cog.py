import json
from typing import Optional

import discord
from discord import app_commands
from discord.ext import commands

from bot.embeds import build_error_embed
from utils.logging_setup import get_logger

logger = get_logger("bot.cogs.config")


def is_admin():
    async def predicate(interaction: discord.Interaction) -> bool:
        if not interaction.guild_id:
            raise app_commands.CheckFailure("This only works inside a server.")
        member = interaction.user
        if isinstance(member, discord.Member) and member.guild_permissions.administrator:
            return True
        raise app_commands.CheckFailure("You need Administrator permission to do that.")
    return app_commands.check(predicate)


class ConfigCog(commands.Cog):
    def __init__(self, bot) -> None:
        self.bot = bot

    config_group = app_commands.Group(name="configure", description="Configure Aegis for this server")

    @config_group.command(name="show", description="Show current Aegis configuration")
    @is_admin()
    async def config_show(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        cfg = self.bot.repository.upsert_server(str(interaction.guild_id))

        embed = discord.Embed(
            title=f"Config — {interaction.guild.name}",
            color=0x5865F2,
        )
        embed.add_field(name="Auto scan", value="on" if cfg.get("auto_scan") else "off", inline=True)
        embed.add_field(name="Auto delete", value="on" if cfg.get("auto_delete") else "off", inline=True)
        embed.add_field(name="Scan edits", value="on" if cfg.get("scan_edited_messages", 1) else "off", inline=True)
        embed.add_field(name="Threshold", value=cfg.get("risk_threshold", "suspicious").replace("_", " ").title(), inline=True)
        embed.add_field(name="Rate limit", value=f"{cfg.get('rate_limit_scans', 5)} scans / {cfg.get('rate_limit_window', 60)}s", inline=True)

        log_ch = cfg.get("log_channel_id")
        embed.add_field(name="Log channel", value=f"<#{log_ch}>" if log_ch else "not set", inline=True)

        mod_role = cfg.get("moderator_role_id")
        embed.add_field(name="Mod role", value=f"<@&{mod_role}>" if mod_role else "not set", inline=True)

        quarantine_ch = cfg.get("quarantine_channel_id")
        embed.add_field(name="Quarantine channel", value=f"<#{quarantine_ch}>" if quarantine_ch else "not set", inline=True)

        ignored = _parse_list(cfg.get("ignored_channels", "[]"))
        if ignored:
            embed.add_field(name="Ignored channels", value=", ".join(f"<#{c}>" for c in ignored[:5]), inline=False)

        blocked = _parse_list(cfg.get("blocked_types", "[]"))
        if blocked:
            embed.add_field(name="Blocked types", value=", ".join(f"`.{t}`" for t in blocked), inline=False)

        allowed = _parse_list(cfg.get("allowed_types", "[]"))
        if allowed:
            embed.add_field(name="Allowed types", value=", ".join(f"`.{t}`" for t in allowed), inline=False)

        embed.set_footer(text="Aegis")
        await interaction.followup.send(embed=embed, ephemeral=True)

    @config_group.command(name="auto_scan", description="Enable or disable automatic scanning")
    @app_commands.describe(enabled="Turn auto scanning on or off")
    @is_admin()
    async def config_auto_scan(self, interaction: discord.Interaction, enabled: bool) -> None:
        self.bot.repository.update_server(str(interaction.guild_id), auto_scan=1 if enabled else 0)
        await interaction.response.send_message(
            f"Auto scanning {'enabled' if enabled else 'disabled'}.", ephemeral=True
        )

    @config_group.command(name="auto_delete", description="Enable or disable auto-deleting flagged messages")
    @app_commands.describe(enabled="Turn auto-delete on or off")
    @is_admin()
    async def config_auto_delete(self, interaction: discord.Interaction, enabled: bool) -> None:
        self.bot.repository.update_server(str(interaction.guild_id), auto_delete=1 if enabled else 0)
        await interaction.response.send_message(
            f"Auto delete {'enabled' if enabled else 'disabled'}.", ephemeral=True
        )

    @config_group.command(name="scan_edits", description="Enable or disable scanning edited messages")
    @app_commands.describe(enabled="Scan messages when they are edited")
    @is_admin()
    async def config_scan_edits(self, interaction: discord.Interaction, enabled: bool) -> None:
        self.bot.repository.update_server(str(interaction.guild_id), scan_edited_messages=1 if enabled else 0)
        await interaction.response.send_message(
            f"Scanning edited messages {'enabled' if enabled else 'disabled'}.", ephemeral=True
        )

    @config_group.command(name="threshold", description="Set the minimum verdict level for auto actions")
    @app_commands.describe(level="Threshold level")
    @app_commands.choices(level=[
        app_commands.Choice(name="Low Risk", value="low_risk"),
        app_commands.Choice(name="Suspicious", value="suspicious"),
        app_commands.Choice(name="Malicious", value="malicious"),
        app_commands.Choice(name="Critical", value="critical"),
    ])
    @is_admin()
    async def config_threshold(self, interaction: discord.Interaction, level: app_commands.Choice[str]) -> None:
        self.bot.repository.update_server(str(interaction.guild_id), risk_threshold=level.value)
        await interaction.response.send_message(f"Threshold set to **{level.name}**.", ephemeral=True)

    @config_group.command(name="log_channel", description="Set the channel for scan logs")
    @app_commands.describe(channel="Channel to send logs to")
    @is_admin()
    async def config_log_channel(self, interaction: discord.Interaction, channel: discord.TextChannel) -> None:
        self.bot.repository.update_server(str(interaction.guild_id), log_channel_id=str(channel.id))
        await interaction.response.send_message(f"Log channel set to {channel.mention}.", ephemeral=True)

    @config_group.command(name="moderator_role", description="Set the role to ping on threat detection")
    @app_commands.describe(role="Moderator role to ping")
    @is_admin()
    async def config_moderator_role(self, interaction: discord.Interaction, role: discord.Role) -> None:
        self.bot.repository.update_server(str(interaction.guild_id), moderator_role_id=str(role.id))
        await interaction.response.send_message(f"Mod role set to {role.mention}.", ephemeral=True)

    @config_group.command(name="quarantine_channel", description="Set a channel for threat reports")
    @app_commands.describe(channel="Channel for quarantine alerts")
    @is_admin()
    async def config_quarantine_channel(self, interaction: discord.Interaction, channel: discord.TextChannel) -> None:
        self.bot.repository.update_server(str(interaction.guild_id), quarantine_channel_id=str(channel.id))
        await interaction.response.send_message(
            f"Quarantine alerts will be sent to {channel.mention}.", ephemeral=True
        )

    @config_group.command(name="block_type", description="Block or unblock a file extension")
    @app_commands.describe(extension="Extension without dot (e.g. exe)", action="Block or unblock")
    @app_commands.choices(action=[
        app_commands.Choice(name="Block", value="add"),
        app_commands.Choice(name="Unblock", value="remove"),
    ])
    @is_admin()
    async def config_block_type(
        self, interaction: discord.Interaction, extension: str, action: app_commands.Choice[str]
    ) -> None:
        ext = extension.lower().lstrip(".")
        cfg = self.bot.repository.upsert_server(str(interaction.guild_id))
        blocked = _parse_list(cfg.get("blocked_types", "[]"))
        if action.value == "add":
            if ext not in blocked:
                blocked.append(ext)
        else:
            blocked = [e for e in blocked if e != ext]
        self.bot.repository.update_server(str(interaction.guild_id), blocked_types=json.dumps(blocked))
        await interaction.response.send_message(
            f"`.{ext}` {'blocked' if action.value == 'add' else 'unblocked'}.", ephemeral=True
        )

    @config_group.command(name="allow_type", description="Restrict scanning to specific extensions only")
    @app_commands.describe(extension="Extension without dot (e.g. pdf)", action="Add or remove from allowlist")
    @app_commands.choices(action=[
        app_commands.Choice(name="Allow", value="add"),
        app_commands.Choice(name="Remove", value="remove"),
    ])
    @is_admin()
    async def config_allow_type(
        self, interaction: discord.Interaction, extension: str, action: app_commands.Choice[str]
    ) -> None:
        ext = extension.lower().lstrip(".")
        cfg = self.bot.repository.upsert_server(str(interaction.guild_id))
        allowed = _parse_list(cfg.get("allowed_types", "[]"))
        if action.value == "add":
            if ext not in allowed:
                allowed.append(ext)
        else:
            allowed = [e for e in allowed if e != ext]
        self.bot.repository.update_server(str(interaction.guild_id), allowed_types=json.dumps(allowed))
        await interaction.response.send_message(
            f"`.{ext}` {'added to' if action.value == 'add' else 'removed from'} the allowlist.", ephemeral=True
        )

    @config_group.command(name="ignore_channel", description="Add or remove a channel from scanning")
    @app_commands.describe(channel="Channel to toggle", action="Ignore or resume scanning")
    @app_commands.choices(action=[
        app_commands.Choice(name="Stop scanning", value="add"),
        app_commands.Choice(name="Resume scanning", value="remove"),
    ])
    @is_admin()
    async def config_ignore_channel(
        self, interaction: discord.Interaction, channel: discord.TextChannel, action: app_commands.Choice[str]
    ) -> None:
        cfg = self.bot.repository.upsert_server(str(interaction.guild_id))
        ignored = _parse_list(cfg.get("ignored_channels", "[]"))
        ch_id = str(channel.id)
        if action.value == "add":
            if ch_id not in ignored:
                ignored.append(ch_id)
        else:
            ignored = [c for c in ignored if c != ch_id]
        self.bot.repository.update_server(str(interaction.guild_id), ignored_channels=json.dumps(ignored))
        await interaction.response.send_message(
            f"{channel.mention} {'will no longer be scanned' if action.value == 'add' else 'will now be scanned'}.",
            ephemeral=True,
        )

    @config_group.command(name="whitelist_hash", description="Whitelist a SHA256 hash for this server")
    @app_commands.describe(sha256="SHA256 hash to whitelist", reason="Why you're whitelisting it")
    @is_admin()
    async def config_whitelist_hash(
        self, interaction: discord.Interaction, sha256: str, reason: Optional[str] = None
    ) -> None:
        sha256 = sha256.strip().lower()
        if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
            await interaction.response.send_message("That doesn't look like a valid SHA256 hash.", ephemeral=True)
            return
        self.bot.repository.add_whitelisted_hash(
            sha256=sha256, added_by=str(interaction.user.id),
            guild_id=str(interaction.guild_id), reason=reason,
        )
        await interaction.response.send_message(f"Hash `{sha256[:16]}…` whitelisted.", ephemeral=True)

    async def cog_app_command_error(self, interaction: discord.Interaction, error: app_commands.AppCommandError) -> None:
        if isinstance(error, app_commands.CheckFailure):
            await interaction.response.send_message(str(error), ephemeral=True)
        else:
            logger.error("Config command error: %s", error)
            if not interaction.response.is_done():
                await interaction.response.send_message("Something went wrong.", ephemeral=True)


def _parse_list(value) -> list:
    if isinstance(value, list):
        return value
    try:
        return json.loads(value or "[]")
    except Exception:
        return []
