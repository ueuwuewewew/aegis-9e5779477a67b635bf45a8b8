import sqlite3
from pathlib import Path
from utils.logging_setup import get_logger

logger = get_logger("database.models")

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS servers (
    guild_id                TEXT PRIMARY KEY,
    auto_scan               INTEGER NOT NULL DEFAULT 1,
    max_file_size           INTEGER NOT NULL DEFAULT 52428800,
    risk_threshold          TEXT NOT NULL DEFAULT 'suspicious',
    auto_delete             INTEGER NOT NULL DEFAULT 0,
    log_channel_id          TEXT,
    moderator_role_id       TEXT,
    quarantine_channel_id   TEXT,
    ignored_channels        TEXT NOT NULL DEFAULT '[]',
    ignored_roles           TEXT NOT NULL DEFAULT '[]',
    whitelisted_roles       TEXT NOT NULL DEFAULT '[]',
    allowed_types           TEXT NOT NULL DEFAULT '[]',
    blocked_types           TEXT NOT NULL DEFAULT '[]',
    cooldown_seconds        INTEGER NOT NULL DEFAULT 10,
    rate_limit_scans        INTEGER NOT NULL DEFAULT 5,
    rate_limit_window       INTEGER NOT NULL DEFAULT 60,
    scan_edited_messages    INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at              TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS users (
    user_id         TEXT PRIMARY KEY,
    username        TEXT NOT NULL,
    discriminator   TEXT NOT NULL DEFAULT '0',
    scan_count      INTEGER NOT NULL DEFAULT 0,
    flagged_count   INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS files (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256          TEXT NOT NULL UNIQUE,
    sha1            TEXT NOT NULL,
    md5             TEXT NOT NULL,
    filename        TEXT NOT NULL,
    file_size       INTEGER NOT NULL,
    mime_type       TEXT,
    file_type       TEXT,
    magic_bytes     TEXT,
    fuzzy_hash      TEXT,
    first_seen      TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen       TEXT NOT NULL DEFAULT (datetime('now')),
    scan_count      INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256);
CREATE INDEX IF NOT EXISTS idx_files_md5 ON files(md5);

CREATE TABLE IF NOT EXISTS scan_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL UNIQUE,
    target_type     TEXT NOT NULL,
    target_ref      TEXT NOT NULL,
    guild_id        TEXT,
    channel_id      TEXT,
    user_id         TEXT,
    verdict         TEXT NOT NULL,
    risk_score      INTEGER NOT NULL DEFAULT 0,
    detection_names TEXT NOT NULL DEFAULT '[]',
    detection_reasons TEXT NOT NULL DEFAULT '[]',
    modules_used    TEXT NOT NULL DEFAULT '[]',
    recommendations TEXT NOT NULL DEFAULT '[]',
    scan_duration   REAL NOT NULL DEFAULT 0,
    raw_report      TEXT NOT NULL DEFAULT '{}',
    scanned_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_scan_results_guild ON scan_results(guild_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_user ON scan_results(user_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_target ON scan_results(target_ref);
CREATE INDEX IF NOT EXISTS idx_scan_results_verdict ON scan_results(verdict);

CREATE TABLE IF NOT EXISTS url_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    url             TEXT NOT NULL UNIQUE,
    url_hash        TEXT NOT NULL,
    final_url       TEXT,
    redirect_chain  TEXT NOT NULL DEFAULT '[]',
    ssl_valid       INTEGER,
    verdict         TEXT NOT NULL,
    risk_score      INTEGER NOT NULL DEFAULT 0,
    detection_reasons TEXT NOT NULL DEFAULT '[]',
    first_seen      TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen       TEXT NOT NULL DEFAULT (datetime('now')),
    scan_count      INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_url_results_hash ON url_results(url_hash);

CREATE TABLE IF NOT EXISTS detection_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL,
    guild_id        TEXT,
    channel_id      TEXT,
    user_id         TEXT,
    target_type     TEXT NOT NULL,
    target_ref      TEXT NOT NULL,
    verdict         TEXT NOT NULL,
    detection_names TEXT NOT NULL DEFAULT '[]',
    action_taken    TEXT,
    detected_at     TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY(scan_id) REFERENCES scan_results(scan_id)
);

CREATE TABLE IF NOT EXISTS quarantine (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id        TEXT NOT NULL,
    channel_id      TEXT NOT NULL,
    message_id      TEXT NOT NULL,
    user_id         TEXT NOT NULL,
    content_preview TEXT,
    scan_id         TEXT,
    verdict         TEXT NOT NULL,
    risk_score      INTEGER NOT NULL DEFAULT 0,
    resolved        INTEGER NOT NULL DEFAULT 0,
    resolved_by     TEXT,
    resolved_at     TEXT,
    quarantined_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS whitelisted_hashes (
    sha256          TEXT PRIMARY KEY,
    added_by        TEXT NOT NULL,
    guild_id        TEXT,
    reason          TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS false_positive_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL,
    reported_by     TEXT NOT NULL,
    guild_id        TEXT,
    reason          TEXT,
    status          TEXT NOT NULL DEFAULT 'pending',
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY(scan_id) REFERENCES scan_results(scan_id)
);

CREATE TABLE IF NOT EXISTS false_negative_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref      TEXT NOT NULL,
    target_type     TEXT NOT NULL,
    reported_by     TEXT NOT NULL,
    guild_id        TEXT,
    reason          TEXT,
    status          TEXT NOT NULL DEFAULT 'pending',
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS statistics (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id        TEXT,
    stat_date       TEXT NOT NULL DEFAULT (date('now')),
    total_scans     INTEGER NOT NULL DEFAULT 0,
    malicious_count INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    safe_count      INTEGER NOT NULL DEFAULT 0,
    files_scanned   INTEGER NOT NULL DEFAULT 0,
    urls_scanned    INTEGER NOT NULL DEFAULT 0,
    messages_scanned INTEGER NOT NULL DEFAULT 0,
    avg_scan_time   REAL NOT NULL DEFAULT 0,
    UNIQUE(guild_id, stat_date)
);
"""

MIGRATIONS = [
    "ALTER TABLE files ADD COLUMN fuzzy_hash TEXT",
    "ALTER TABLE servers ADD COLUMN moderator_role_id TEXT",
    "ALTER TABLE servers ADD COLUMN quarantine_channel_id TEXT",
    "ALTER TABLE servers ADD COLUMN scan_edited_messages INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE statistics ADD COLUMN avg_scan_time REAL NOT NULL DEFAULT 0",
]


def initialize_database(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    _run_migrations(conn)
    logger.info("Database initialized at %s", db_path)
    return conn


def _run_migrations(conn: sqlite3.Connection) -> None:
    for sql in MIGRATIONS:
        try:
            conn.execute(sql)
            conn.commit()
        except Exception:
            pass
