import discord
from discord import app_commands
from discord.ext import commands

from bot.embeds import build_info_embed
from utils.logging_setup import get_logger

logger = get_logger("bot.cogs.info")


class InfoCog(commands.Cog):
    def __init__(self, bot) -> None:
        self.bot = bot

    @app_commands.command(name="ping", description="Check bot latency")
    async def ping(self, interaction: discord.Interaction) -> None:
        latency_ms = round(self.bot.latency * 1000)
        embed = discord.Embed(
            title="Pong",
            description=f"**{latency_ms}ms**",
            color=0x2ECC71 if latency_ms < 200 else 0xE74C3C,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @app_commands.command(name="info", description="About Aegis")
    async def info(self, interaction: discord.Interaction) -> None:
        embed = build_info_embed()
        await interaction.response.send_message(embed=embed)

    @app_commands.command(name="help", description="Show available commands")
    async def help(self, interaction: discord.Interaction) -> None:
        embed = discord.Embed(
            title="Help",
            color=0x5865F2,
        )
        embed.add_field(
            name="Scanning",
            value=(
                "`/scan file` — scan an uploaded file\n"
                "`/scan url` — scan a URL\n"
                "`/scan message` — check a message for scams\n"
                "`/hash` — look up a SHA256 hash"
            ),
            inline=False,
        )
        embed.add_field(
            name="History & stats",
            value=(
                "`/history` — recent scan history\n"
                "`/stats` — server or global statistics"
            ),
            inline=False,
        )
        embed.add_field(
            name="Reporting",
            value="`/report` — flag a false positive or missed threat",
            inline=False,
        )
        embed.add_field(
            name="Admin",
            value=(
                "`/configure show` — view current config\n"
                "`/configure auto_scan` — toggle scanning\n"
                "`/configure auto_delete` — toggle auto-delete\n"
                "`/configure threshold` — set action threshold\n"
                "`/configure log_channel` — set log channel\n"
                "`/configure ignore_channel` — ignore a channel\n"
                "`/configure whitelist_hash` — whitelist a file hash"
            ),
            inline=False,
        )
        embed.add_field(
            name="Other",
            value=(
                "`/help` — this message\n"
                "`/info` — about Aegis\n"
                "`/ping` — latency check"
            ),
            inline=False,
        )
        embed.set_footer(text="Aegis auto-scans all attachments, URLs, and messages in enabled servers.")
        await interaction.response.send_message(embed=embed, ephemeral=True)

