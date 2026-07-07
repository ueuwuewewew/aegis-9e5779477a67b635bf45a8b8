import asyncio
import signal
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import config.settings as settings
from utils.logging_setup import setup_logging, get_logger
from utils.temp_storage import TempStorage
from database.models import initialize_database
from database.repository import Repository
from cache.scan_cache import ScanCache
from scanner.orchestrator import ScanOrchestrator
from intelligence.local_db import load_intelligence
from bot.client import AegisBot

logger = setup_logging(
    logs_dir=settings.LOGS_DIR,
    log_level=settings.LOG_LEVEL,
    max_bytes=settings.LOG_MAX_BYTES,
    backup_count=settings.LOG_BACKUP_COUNT,
)

root_logger = get_logger("main")


async def main() -> None:
    root_logger.info("Aegis starting up")

    load_intelligence()
    root_logger.info("Local intelligence databases loaded")

    conn = initialize_database(settings.DATABASE_PATH)
    repository = Repository(conn)
    cache = ScanCache(ttl_seconds=3600, max_size=10000)
    temp_storage = TempStorage(settings.TEMP_DIR)
    orchestrator = ScanOrchestrator(
        repository=repository,
        cache=cache,
        temp_storage=temp_storage,
    )

    bot = AegisBot(
        repository=repository,
        cache=cache,
        temp_storage=temp_storage,
        orchestrator=orchestrator,
    )

    loop = asyncio.get_event_loop()

    def _shutdown(signum, frame):
        root_logger.info("Received signal %s — shutting down", signum)
        asyncio.create_task(bot.close())

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda s=sig: asyncio.create_task(_shutdown_async(bot, s)))
        except NotImplementedError:
            signal.signal(sig, _shutdown)

    try:
        root_logger.info("Connecting to Discord")
        await bot.start(settings.DISCORD_BOT_TOKEN)
    except KeyboardInterrupt:
        root_logger.info("Interrupted by user")
    finally:
        if not bot.is_closed():
            await bot.close()
        conn.close()
        root_logger.info("Aegis shutdown complete")


async def _shutdown_async(bot, signum) -> None:
    root_logger.info("Graceful shutdown initiated (signal %s)", signum)
    await bot.close()


if __name__ == "__main__":
    asyncio.run(main())
