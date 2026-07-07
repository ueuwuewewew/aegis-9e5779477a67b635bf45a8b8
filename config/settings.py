import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).parent.parent

DISCORD_BOT_TOKEN = os.environ["DISCORD_BOT_TOKEN"]
DISCORD_APPLICATION_ID = os.environ.get("DISCORD_APPLICATION_ID", "")

DATABASE_PATH = BASE_DIR / "database" / "aegis.db"
LOGS_DIR = BASE_DIR / "logs"
TEMP_DIR = BASE_DIR / "temp"
YARA_RULES_DIR = BASE_DIR / "rules" / "yara"

MAX_FILE_SIZE_BYTES = int(os.environ.get("MAX_FILE_SIZE_MB", "50")) * 1024 * 1024
MAX_ARCHIVE_DEPTH = int(os.environ.get("MAX_ARCHIVE_DEPTH", "5"))
MAX_ARCHIVE_SIZE_BYTES = int(os.environ.get("MAX_ARCHIVE_SIZE_MB", "200")) * 1024 * 1024
MAX_SCAN_WORKERS = int(os.environ.get("MAX_SCAN_WORKERS", "4"))
MAX_REDIRECTS = int(os.environ.get("MAX_REDIRECTS", "10"))
URL_TIMEOUT = int(os.environ.get("URL_TIMEOUT", "15"))
MAX_URL_DOWNLOAD_BYTES = int(os.environ.get("MAX_URL_DOWNLOAD_MB", "25")) * 1024 * 1024
SCAN_TIMEOUT = int(os.environ.get("SCAN_TIMEOUT", "120"))

CLAMAV_HOST = os.environ.get("CLAMAV_HOST", "localhost")
CLAMAV_PORT = int(os.environ.get("CLAMAV_PORT", "3310"))
CLAMAV_ENABLED = os.environ.get("CLAMAV_ENABLED", "true").lower() == "true"

FLOSS_PATH = os.environ.get("FLOSS_PATH", "floss")
CAPA_PATH = os.environ.get("CAPA_PATH", "capa")
DIE_PATH = os.environ.get("DIE_PATH", "diec")
EXIFTOOL_PATH = os.environ.get("EXIFTOOL_PATH", "exiftool")

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
LOG_MAX_BYTES = int(os.environ.get("LOG_MAX_MB", "10")) * 1024 * 1024
LOG_BACKUP_COUNT = int(os.environ.get("LOG_BACKUP_COUNT", "5"))

DEFAULT_COOLDOWN_SECONDS = int(os.environ.get("DEFAULT_COOLDOWN_SECONDS", "10"))
DEFAULT_RATE_LIMIT_SCANS = int(os.environ.get("DEFAULT_RATE_LIMIT_SCANS", "5"))
DEFAULT_RATE_LIMIT_WINDOW = int(os.environ.get("DEFAULT_RATE_LIMIT_WINDOW", "60"))

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".download", ".loan", ".work", ".party", ".faith", ".cricket",
    ".science", ".stream", ".gdn", ".racing", ".win", ".review",
    ".accountant", ".date", ".trade", ".webcam", ".kim", ".country",
    ".men", ".bid", ".in.net",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "rebrand.ly", "short.io", "cutt.ly", "tiny.cc", "is.gd", "v.gd",
    "clck.ru", "qr.ae", "adf.ly", "bc.vc", "bom.so", "yep.it",
    "prettylinkpro.com", "lnkd.in", "dlvr.it", "su.pr", "snurl.com",
    "x.co", "u.to", "shorturl.at", "rb.gy", "shrinkme.io",
}

SUPPORTED_ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".tar.gz", ".tar.bz2"}
SUPPORTED_EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".sys", ".elf", ".so", ".dylib", ".apk", ".dex"}
SUPPORTED_SCRIPT_EXTENSIONS = {".py", ".js", ".ps1", ".bat", ".cmd", ".sh", ".bash", ".lua", ".vbs", ".wsf"}
SUPPORTED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
SUPPORTED_PDF_EXTENSIONS = {".pdf"}

CELERY_ENABLED = os.environ.get("CELERY_ENABLED", "false").lower() == "true"
CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/0")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/0")

LOGS_DIR.mkdir(parents=True, exist_ok=True)
TEMP_DIR.mkdir(parents=True, exist_ok=True)
YARA_RULES_DIR.mkdir(parents=True, exist_ok=True)
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
