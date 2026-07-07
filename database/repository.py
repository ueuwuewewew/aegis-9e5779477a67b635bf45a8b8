import json
import sqlite3
import uuid
from datetime import datetime
from typing import Optional

from utils.logging_setup import get_logger

logger = get_logger("database.repository")


class Repository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._lock = __import__("threading").Lock()

    def _execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def _executemany(self, sql: str, params_seq) -> None:
        with self._lock:
            self._conn.executemany(sql, params_seq)
            self._conn.commit()

    def _commit(self) -> None:
        with self._lock:
            self._conn.commit()

    def upsert_server(self, guild_id: str) -> dict:
        self._execute("INSERT OR IGNORE INTO servers (guild_id) VALUES (?)", (guild_id,))
        self._commit()
        return self.get_server(guild_id)

    def get_server(self, guild_id: str) -> Optional[dict]:
        row = self._execute("SELECT * FROM servers WHERE guild_id = ?", (guild_id,)).fetchone()
        return dict(row) if row else None

    def update_server(self, guild_id: str, **kwargs) -> None:
        if not kwargs:
            return
        kwargs["updated_at"] = datetime.utcnow().isoformat()
        sets = ", ".join(f"{k} = ?" for k in kwargs)
        values = list(kwargs.values()) + [guild_id]
        self._execute(f"UPDATE servers SET {sets} WHERE guild_id = ?", tuple(values))
        self._commit()

    def upsert_user(self, user_id: str, username: str, discriminator: str = "0") -> None:
        self._execute(
            """
            INSERT INTO users (user_id, username, discriminator)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                username = excluded.username,
                updated_at = datetime('now')
            """,
            (user_id, username, discriminator),
        )
        self._commit()

    def increment_user_scan(self, user_id: str, flagged: bool = False) -> None:
        if flagged:
            self._execute(
                "UPDATE users SET scan_count = scan_count + 1, flagged_count = flagged_count + 1, updated_at = datetime('now') WHERE user_id = ?",
                (user_id,),
            )
        else:
            self._execute(
                "UPDATE users SET scan_count = scan_count + 1, updated_at = datetime('now') WHERE user_id = ?",
                (user_id,),
            )
        self._commit()

    def upsert_file(
        self,
        sha256: str,
        sha1: str,
        md5: str,
        filename: str,
        file_size: int,
        mime_type: str,
        file_type: str,
        magic_bytes: str,
        fuzzy_hash: Optional[str] = None,
    ) -> None:
        self._execute(
            """
            INSERT INTO files (sha256, sha1, md5, filename, file_size, mime_type, file_type, magic_bytes, fuzzy_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256) DO UPDATE SET
                last_seen = datetime('now'),
                scan_count = scan_count + 1,
                fuzzy_hash = COALESCE(excluded.fuzzy_hash, files.fuzzy_hash)
            """,
            (sha256, sha1, md5, filename, file_size, mime_type, file_type, magic_bytes, fuzzy_hash),
        )
        self._commit()

    def get_file_by_sha256(self, sha256: str) -> Optional[dict]:
        row = self._execute("SELECT * FROM files WHERE sha256 = ?", (sha256,)).fetchone()
        return dict(row) if row else None

    def save_scan_result(
        self,
        target_type: str,
        target_ref: str,
        verdict: str,
        risk_score: int,
        detection_names: list,
        detection_reasons: list,
        modules_used: list,
        recommendations: list,
        scan_duration: float,
        raw_report: dict,
        guild_id: Optional[str] = None,
        channel_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> str:
        scan_id = str(uuid.uuid4())
        self._execute(
            """
            INSERT INTO scan_results
                (scan_id, target_type, target_ref, guild_id, channel_id, user_id,
                 verdict, risk_score, detection_names, detection_reasons,
                 modules_used, recommendations, scan_duration, raw_report)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id, target_type, target_ref, guild_id, channel_id, user_id,
                verdict, risk_score,
                json.dumps(detection_names),
                json.dumps(detection_reasons),
                json.dumps(modules_used),
                json.dumps(recommendations),
                scan_duration,
                json.dumps(raw_report),
            ),
        )
        self._commit()
        return scan_id

    def get_cached_scan_by_sha256(self, sha256: str) -> Optional[dict]:
        row = self._execute(
            "SELECT * FROM scan_results WHERE target_ref = ? ORDER BY scanned_at DESC LIMIT 1",
            (sha256,),
        ).fetchone()
        return dict(row) if row else None

    def get_cached_url_scan(self, url_hash: str) -> Optional[dict]:
        row = self._execute(
            "SELECT * FROM url_results WHERE url_hash = ? ORDER BY last_seen DESC LIMIT 1",
            (url_hash,),
        ).fetchone()
        return dict(row) if row else None

    def upsert_url_result(
        self,
        url: str,
        url_hash: str,
        final_url: str,
        redirect_chain: list,
        ssl_valid: Optional[bool],
        verdict: str,
        risk_score: int,
        detection_reasons: list,
    ) -> None:
        self._execute(
            """
            INSERT INTO url_results
                (url, url_hash, final_url, redirect_chain, ssl_valid, verdict, risk_score, detection_reasons)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(url) DO UPDATE SET
                final_url = excluded.final_url,
                redirect_chain = excluded.redirect_chain,
                ssl_valid = excluded.ssl_valid,
                verdict = excluded.verdict,
                risk_score = excluded.risk_score,
                detection_reasons = excluded.detection_reasons,
                last_seen = datetime('now'),
                scan_count = scan_count + 1
            """,
            (
                url, url_hash, final_url,
                json.dumps(redirect_chain),
                1 if ssl_valid else 0 if ssl_valid is not None else None,
                verdict, risk_score,
                json.dumps(detection_reasons),
            ),
        )
        self._commit()

    def record_detection(
        self,
        scan_id: str,
        target_type: str,
        target_ref: str,
        verdict: str,
        detection_names: list,
        action_taken: Optional[str] = None,
        guild_id: Optional[str] = None,
        channel_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> None:
        self._execute(
            """
            INSERT INTO detection_history
                (scan_id, guild_id, channel_id, user_id, target_type, target_ref,
                 verdict, detection_names, action_taken)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id, guild_id, channel_id, user_id,
                target_type, target_ref, verdict,
                json.dumps(detection_names), action_taken,
            ),
        )
        self._commit()

    def quarantine_message(
        self,
        guild_id: str,
        channel_id: str,
        message_id: str,
        user_id: str,
        content_preview: str,
        scan_id: str,
        verdict: str,
        risk_score: int,
    ) -> None:
        self._execute(
            """
            INSERT INTO quarantine
                (guild_id, channel_id, message_id, user_id, content_preview, scan_id, verdict, risk_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (guild_id, channel_id, message_id, user_id, content_preview, scan_id, verdict, risk_score),
        )
        self._commit()

    def resolve_quarantine(self, quarantine_id: int, resolved_by: str) -> None:
        self._execute(
            """
            UPDATE quarantine SET resolved = 1, resolved_by = ?, resolved_at = datetime('now')
            WHERE id = ?
            """,
            (resolved_by, quarantine_id),
        )
        self._commit()

    def get_quarantine_list(self, guild_id: str, limit: int = 20) -> list:
        rows = self._execute(
            "SELECT * FROM quarantine WHERE guild_id = ? AND resolved = 0 ORDER BY quarantined_at DESC LIMIT ?",
            (guild_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def is_hash_whitelisted(self, sha256: str, guild_id: Optional[str] = None) -> bool:
        row = self._execute(
            "SELECT 1 FROM whitelisted_hashes WHERE sha256 = ? AND (guild_id IS NULL OR guild_id = ?)",
            (sha256, guild_id),
        ).fetchone()
        return row is not None

    def add_whitelisted_hash(
        self, sha256: str, added_by: str, guild_id: Optional[str] = None, reason: Optional[str] = None
    ) -> None:
        self._execute(
            "INSERT OR IGNORE INTO whitelisted_hashes (sha256, added_by, guild_id, reason) VALUES (?, ?, ?, ?)",
            (sha256, added_by, guild_id, reason),
        )
        self._commit()

    def report_false_positive(
        self, scan_id: str, reported_by: str, guild_id: Optional[str] = None, reason: Optional[str] = None
    ) -> None:
        self._execute(
            "INSERT INTO false_positive_reports (scan_id, reported_by, guild_id, reason) VALUES (?, ?, ?, ?)",
            (scan_id, reported_by, guild_id, reason),
        )
        self._commit()

    def report_false_negative(
        self, target_ref: str, target_type: str, reported_by: str, guild_id: Optional[str] = None, reason: Optional[str] = None
    ) -> None:
        self._execute(
            "INSERT INTO false_negative_reports (target_ref, target_type, reported_by, guild_id, reason) VALUES (?, ?, ?, ?, ?)",
            (target_ref, target_type, reported_by, guild_id, reason),
        )
        self._commit()

    def get_scan_history(self, guild_id: str, limit: int = 15) -> list:
        rows = self._execute(
            "SELECT * FROM scan_results WHERE guild_id = ? ORDER BY scanned_at DESC LIMIT ?",
            (guild_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_scan_by_id(self, scan_id: str) -> Optional[dict]:
        row = self._execute("SELECT * FROM scan_results WHERE scan_id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def get_scans_by_user(self, user_id: str, guild_id: Optional[str] = None, limit: int = 10) -> list:
        if guild_id:
            rows = self._execute(
                "SELECT * FROM scan_results WHERE user_id = ? AND guild_id = ? ORDER BY scanned_at DESC LIMIT ?",
                (user_id, guild_id, limit),
            ).fetchall()
        else:
            rows = self._execute(
                "SELECT * FROM scan_results WHERE user_id = ? ORDER BY scanned_at DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def increment_stats(
        self, guild_id: Optional[str], verdict: str, target_type: str, scan_duration: float = 0.0
    ) -> None:
        verdict_col = {
            "safe": "safe_count",
            "low_risk": "safe_count",
            "suspicious": "suspicious_count",
            "malicious": "malicious_count",
            "critical": "malicious_count",
        }.get(verdict.lower(), "safe_count")

        type_col = {
            "file": "files_scanned",
            "url": "urls_scanned",
            "message": "messages_scanned",
        }.get(target_type.lower(), "files_scanned")

        self._execute(
            f"""
            INSERT INTO statistics (guild_id, stat_date, total_scans, {verdict_col}, {type_col}, avg_scan_time)
            VALUES (?, date('now'), 1, 1, 1, ?)
            ON CONFLICT(guild_id, stat_date) DO UPDATE SET
                total_scans = total_scans + 1,
                {verdict_col} = {verdict_col} + 1,
                {type_col} = {type_col} + 1,
                avg_scan_time = (avg_scan_time * total_scans + ?) / (total_scans + 1)
            """,
            (guild_id, scan_duration, scan_duration),
        )
        self._commit()

    def get_global_stats(self) -> dict:
        row = self._execute(
            """
            SELECT
                SUM(total_scans) AS total_scans,
                SUM(malicious_count) AS malicious_count,
                SUM(suspicious_count) AS suspicious_count,
                SUM(safe_count) AS safe_count,
                SUM(files_scanned) AS files_scanned,
                SUM(urls_scanned) AS urls_scanned,
                SUM(messages_scanned) AS messages_scanned,
                AVG(avg_scan_time) AS avg_scan_time
            FROM statistics
            """
        ).fetchone()
        base = dict(row) if row else {}

        top_detections = self._execute(
            """
            SELECT value AS name, COUNT(*) AS count
            FROM scan_results, json_each(detection_names)
            GROUP BY value ORDER BY count DESC LIMIT 5
            """
        ).fetchall()
        base["top_detections"] = [dict(r) for r in top_detections]

        top_servers = self._execute(
            """
            SELECT guild_id, SUM(total_scans) AS scans
            FROM statistics
            WHERE guild_id IS NOT NULL
            GROUP BY guild_id
            ORDER BY scans DESC LIMIT 5
            """
        ).fetchall()
        base["top_servers"] = [dict(r) for r in top_servers]

        top_users = self._execute(
            """
            SELECT user_id, scan_count FROM users
            ORDER BY scan_count DESC LIMIT 5
            """
        ).fetchall()
        base["top_users"] = [dict(r) for r in top_users]

        top_file_types = self._execute(
            """
            SELECT files.file_type AS name, COUNT(*) AS count
            FROM scan_results
            JOIN files ON scan_results.target_ref = files.sha256
            WHERE scan_results.target_type = 'file'
            GROUP BY files.file_type ORDER BY count DESC LIMIT 5
            """
        ).fetchall()
        base["top_file_types"] = [dict(r) for r in top_file_types]

        return base

    def get_guild_stats(self, guild_id: str) -> dict:
        row = self._execute(
            """
            SELECT
                SUM(total_scans) AS total_scans,
                SUM(malicious_count) AS malicious_count,
                SUM(suspicious_count) AS suspicious_count,
                SUM(safe_count) AS safe_count,
                SUM(files_scanned) AS files_scanned,
                SUM(urls_scanned) AS urls_scanned,
                SUM(messages_scanned) AS messages_scanned,
                AVG(avg_scan_time) AS avg_scan_time
            FROM statistics WHERE guild_id = ?
            """,
            (guild_id,),
        ).fetchone()
        base = dict(row) if row else {}

        top_detections = self._execute(
            """
            SELECT value AS name, COUNT(*) AS count
            FROM scan_results, json_each(detection_names)
            WHERE guild_id = ?
            GROUP BY value ORDER BY count DESC LIMIT 5
            """,
            (guild_id,),
        ).fetchall()
        base["top_detections"] = [dict(r) for r in top_detections]

        top_users = self._execute(
            """
            SELECT user_id, scan_count FROM users
            WHERE user_id IN (
                SELECT DISTINCT user_id FROM scan_results WHERE guild_id = ?
            )
            ORDER BY scan_count DESC LIMIT 5
            """,
            (guild_id,),
        ).fetchall()
        base["top_users"] = [dict(r) for r in top_users]

        top_file_types = self._execute(
            """
            SELECT files.file_type AS name, COUNT(*) AS count
            FROM scan_results
            JOIN files ON scan_results.target_ref = files.sha256
            WHERE scan_results.guild_id = ? AND scan_results.target_type = 'file'
            GROUP BY files.file_type ORDER BY count DESC LIMIT 5
            """,
            (guild_id,),
        ).fetchall()
        base["top_file_types"] = [dict(r) for r in top_file_types]

        return base
