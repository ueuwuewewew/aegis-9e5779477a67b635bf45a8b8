import discord
from discord import app_commands
from discord.ext import commands

from utils.logging_setup import get_logger

logger = get_logger("bot.cogs.intel")


def is_admin():
    async def predicate(interaction: discord.Interaction) -> bool:
        if not interaction.guild_id:
            raise app_commands.CheckFailure("This only works inside a server.")
        member = interaction.user
        if isinstance(member, discord.Member) and member.guild_permissions.administrator:
            return True
        raise app_commands.CheckFailure("You need Administrator permission to do that.")
    return app_commands.check(predicate)


class IntelCog(commands.Cog):
    def __init__(self, bot) -> None:
        self.bot = bot

    intel_group = app_commands.Group(
        name="intel",
        description="Manage local threat intelligence",
    )

    @intel_group.command(name="add_hash", description="Add a SHA256 hash to the local database")
    @app_commands.describe(
        sha256="SHA256 hash",
        hash_type="What kind of threat",
    )
    @app_commands.choices(hash_type=[
        app_commands.Choice(name="Malware", value="malware"),
        app_commands.Choice(name="Token Grabber", value="token_grabber"),
        app_commands.Choice(name="Whitelist (safe)", value="whitelist"),
    ])
    @is_admin()
    async def intel_add_hash(
        self,
        interaction: discord.Interaction,
        sha256: str,
        hash_type: app_commands.Choice[str],
    ) -> None:
        sha256 = sha256.strip().lower()
        if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
            await interaction.response.send_message("That doesn't look like a valid SHA256 hash.", ephemeral=True)
            return

        from intelligence.local_db import add_malware_hash, add_token_grabber_hash, add_whitelist_hash

        if hash_type.value == "malware":
            add_malware_hash(sha256)
            msg = f"`{sha256[:16]}…` added to malware hashes."
        elif hash_type.value == "token_grabber":
            add_token_grabber_hash(sha256)
            msg = f"`{sha256[:16]}…` added to token grabber hashes."
        else:
            add_whitelist_hash(sha256)
            msg = f"`{sha256[:16]}…` whitelisted."

        logger.info("Intel hash added: type=%s sha256=%s by %s", hash_type.value, sha256, interaction.user)
        await interaction.response.send_message(msg, ephemeral=True)

    @intel_group.command(name="add_domain", description="Add a domain to the phishing/scam database")
    @app_commands.describe(
        domain="Domain to add (e.g. evil-discord.xyz)",
        domain_type="Type of threat",
    )
    @app_commands.choices(domain_type=[
        app_commands.Choice(name="Phishing", value="phishing"),
        app_commands.Choice(name="Scam", value="scam"),
    ])
    @is_admin()
    async def intel_add_domain(
        self,
        interaction: discord.Interaction,
        domain: str,
        domain_type: app_commands.Choice[str],
    ) -> None:
        domain = domain.strip().lower().lstrip("www.")
        if not domain or "." not in domain:
            await interaction.response.send_message("That doesn't look like a valid domain.", ephemeral=True)
            return

        from intelligence.local_db import add_phishing_domain, add_scam_domain

        if domain_type.value == "phishing":
            add_phishing_domain(domain)
            msg = f"`{domain}` added to phishing domains."
        else:
            add_scam_domain(domain)
            msg = f"`{domain}` added to scam domains."

        logger.info("Intel domain added: type=%s domain=%s by %s", domain_type.value, domain, interaction.user)
        await interaction.response.send_message(msg, ephemeral=True)

    @intel_group.command(name="stats", description="View local intelligence database stats")
    async def intel_stats(self, interaction: discord.Interaction) -> None:
        from intelligence.local_db import get_intel_stats
        stats = get_intel_stats()

        embed = discord.Embed(
            title="Local intelligence DB",
            color=0x5865F2,
        )
        embed.add_field(name="Phishing domains", value=str(stats["phishing_domains"]), inline=True)
        embed.add_field(name="Scam domains", value=str(stats["scam_domains"]), inline=True)
        embed.add_field(name="Malware hashes", value=str(stats["malware_hashes"]), inline=True)
        embed.add_field(name="Token grabber hashes", value=str(stats["token_grabber_hashes"]), inline=True)
        embed.add_field(name="Whitelisted hashes", value=str(stats["whitelisted_hashes"]), inline=True)
        embed.set_footer(text="Aegis")
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @intel_group.command(name="check_domain", description="Check if a domain is in the threat database")
    @app_commands.describe(domain="Domain to look up")
    async def intel_check_domain(self, interaction: discord.Interaction, domain: str) -> None:
        domain = domain.strip().lower().lstrip("www.")
        from intelligence.local_db import is_phishing_domain, is_scam_domain

        results = []
        if is_phishing_domain(domain):
            results.append("**Phishing** — in local phishing database")
        if is_scam_domain(domain):
            results.append("**Scam** — in local scam database")

        if results:
            embed = discord.Embed(
                title=f"`{domain}` — flagged",
                description="\n".join(results),
                color=0xE74C3C,
            )
        else:
            embed = discord.Embed(
                title=f"`{domain}` — not found",
                description="Not in any local threat database.",
                color=0x2ECC71,
            )
        embed.set_footer(text="Aegis")
        await interaction.response.send_message(embed=embed, ephemeral=True)

    async def cog_app_command_error(self, interaction: discord.Interaction, error: app_commands.AppCommandError) -> None:
        if isinstance(error, app_commands.CheckFailure):
            await interaction.response.send_message(str(error), ephemeral=True)
        else:
            logger.error("Intel command error: %s", error)
            if not interaction.response.is_done():
                await interaction.response.send_message("Something went wrong.", ephemeral=True)
