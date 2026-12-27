"""SQLite WAL-mode state store with strictly parameterized queries."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from ratewatch.models import (
    AssessmentStatus,
    ChangeEvent,
    MonitoredSite,
    RateChangeItem,
    RateHistoryRecord,
    RecurrenceType,
    ScheduleType,
    SiteAnalysisResult,
    SiteSnapshot,
    SiteState,
    TrendReport,
)
from ratewatch.security.files import restrict_file_permissions


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    entity_name TEXT NOT NULL DEFAULT '',
    jurisdiction TEXT NOT NULL DEFAULT '',
    program_name TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'NEW',
    assessment_status TEXT NOT NULL DEFAULT 'unknown',
    schedule_type TEXT NOT NULL DEFAULT 'unknown',
    recurrence TEXT NOT NULL DEFAULT 'unknown',
    watch_window_start TEXT,
    watch_window_end TEXT,
    next_check_at TEXT,
    periodic_check_days INTEGER NOT NULL DEFAULT 14,
    schedule_confidence TEXT NOT NULL DEFAULT 'low',
    schedule_reasoning TEXT NOT NULL DEFAULT '',
    tracked_urls_json TEXT NOT NULL DEFAULT '[]',
    last_content_hash TEXT NOT NULL DEFAULT '',
    last_checked_at TEXT,
    last_changed_at TEXT,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscribers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(site_id, email)
);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    captured_at TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    analysis_json TEXT NOT NULL,
    official_announcement_verbatim TEXT NOT NULL DEFAULT '',
    verbatim_source_url TEXT NOT NULL DEFAULT '',
    verbatim_verified INTEGER NOT NULL DEFAULT 0,
    pages_visited INTEGER NOT NULL DEFAULT 0,
    llm_calls_used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rate_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    snapshot_id INTEGER REFERENCES snapshots(id) ON DELETE SET NULL,
    captured_at TEXT NOT NULL,
    rate_name TEXT NOT NULL,
    rate_value TEXT NOT NULL,
    numeric_value REAL,
    unit TEXT NOT NULL DEFAULT 'percent',
    effective_start TEXT,
    effective_end TEXT,
    applies_to TEXT NOT NULL DEFAULT '',
    verbatim_excerpt TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    is_historical_backfill INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS change_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    detected_at TEXT NOT NULL,
    old_snapshot_id INTEGER REFERENCES snapshots(id),
    new_snapshot_id INTEGER NOT NULL REFERENCES snapshots(id),
    category TEXT NOT NULL,
    summary TEXT NOT NULL,
    changes_json TEXT NOT NULL,
    exact_verbatim_wording TEXT NOT NULL DEFAULT '',
    verbatim_source_url TEXT NOT NULL DEFAULT '',
    trend_report_json TEXT,
    notified INTEGER NOT NULL DEFAULT 0,
    notification_details TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS api_usage (
    usage_date TEXT PRIMARY KEY,
    request_count INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    site_id INTEGER,
    actor_email TEXT NOT NULL DEFAULT 'system',
    event_type TEXT NOT NULL,
    message TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_sites_state_next ON sites(state, next_check_at);
CREATE INDEX IF NOT EXISTS idx_snapshots_site ON snapshots(site_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_rate_history_site ON rate_history(site_id, effective_start DESC, captured_at DESC);
CREATE INDEX IF NOT EXISTS idx_changes_site ON change_events(site_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(id DESC);
"""


class Database:
    """Thread-safe SQLite store (each operation opens a clean WAL-mode connection)."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        restrict_file_permissions(self.db_path)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=10000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            # Safe additive migrations for pre-existing local SQLite databases
            migrations = [
                ("sites", "created_by", "TEXT NOT NULL DEFAULT ''"),
                ("snapshots", "official_announcement_verbatim", "TEXT NOT NULL DEFAULT ''"),
                ("snapshots", "verbatim_source_url", "TEXT NOT NULL DEFAULT ''"),
                ("snapshots", "verbatim_verified", "INTEGER NOT NULL DEFAULT 0"),
                ("change_events", "exact_verbatim_wording", "TEXT NOT NULL DEFAULT ''"),
                ("change_events", "verbatim_source_url", "TEXT NOT NULL DEFAULT ''"),
                ("change_events", "trend_report_json", "TEXT"),
                ("audit_log", "actor_email", "TEXT NOT NULL DEFAULT 'system'"),
            ]
            for table, col, col_def in migrations:
                cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
                if col not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")

    def _row_to_site(self, conn: sqlite3.Connection, row: sqlite3.Row) -> MonitoredSite:
        sub_rows = conn.execute(
            "SELECT email FROM subscribers WHERE site_id = ? ORDER BY email ASC",
            (row["id"],),
        ).fetchall()
        tracked: list[str] = []
        try:
            parsed = json.loads(row["tracked_urls_json"] or "[]")
            if isinstance(parsed, list):
                tracked = [str(u) for u in parsed]
        except json.JSONDecodeError:
            tracked = []

        return MonitoredSite(
            id=row["id"],
            url=row["url"],
            display_name=row["display_name"],
            entity_name=row["entity_name"],
            jurisdiction=row["jurisdiction"],
            program_name=row["program_name"],
            state=SiteState(row["state"]),
            assessment_status=AssessmentStatus(row["assessment_status"]),
            schedule_type=ScheduleType(row["schedule_type"]),
            recurrence=RecurrenceType(row["recurrence"]),
            watch_window_start=row["watch_window_start"],
            watch_window_end=row["watch_window_end"],
            next_check_at=row["next_check_at"],
            periodic_check_days=row["periodic_check_days"],
            schedule_confidence=row["schedule_confidence"],
            schedule_reasoning=row["schedule_reasoning"],
            tracked_urls=tracked,
            last_content_hash=row["last_content_hash"],
            last_checked_at=row["last_checked_at"],
            last_changed_at=row["last_changed_at"],
            consecutive_errors=row["consecutive_errors"],
            last_error=row["last_error"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            subscribers=[r["email"] for r in sub_rows],
        )

    def upsert_site(
        self,
        url: str,
        emails: list[str] | None = None,
        display_name: str = "",
        actor_email: str = "system",
    ) -> tuple[MonitoredSite, bool]:
        """Add a new site or attach additional subscriber emails to an existing site.

        Returns (site, created).
        """
        now = utc_now_iso()
        today = date.today().isoformat()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM sites WHERE url = ?", (url,)).fetchone()
            if existing:
                site_id = existing["id"]
                created = False
                if display_name and not existing["display_name"]:
                    conn.execute(
                        "UPDATE sites SET display_name = ?, updated_at = ? WHERE id = ?",
                        (display_name, now, site_id),
                    )
            else:
                cur = conn.execute(
                    """
                    INSERT INTO sites (
                        url, display_name, state, next_check_at, created_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (url, display_name, SiteState.NEW.value, today, actor_email, now, now),
                )
                site_id = int(cur.lastrowid)
                created = True

            for email in emails or []:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO subscribers (site_id, email, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (site_id, email, now),
                )

            row = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            site = self._row_to_site(conn, row)

        self.log_audit(
            event_type="site_added" if created else "site_subscriber_updated",
            site_id=site.id,
            actor_email=actor_email,
            message=f"{'Added' if created else 'Updated'} monitored URL {url}",
            details={"subscribers": site.subscribers},
        )
        return site, created

    def get_site(self, site_id: int) -> Optional[MonitoredSite]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            if not row:
                return None
            return self._row_to_site(conn, row)

    def get_site_by_url(self, url: str) -> Optional[MonitoredSite]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sites WHERE url = ?", (url,)).fetchone()
            if not row:
                return None
            return self._row_to_site(conn, row)

    def list_sites(self) -> list[MonitoredSite]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM sites ORDER BY id ASC").fetchall()
            return [self._row_to_site(conn, r) for r in rows]

    def delete_site(self, site_id: int, actor_email: str = "system") -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM sites WHERE id = ?", (site_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.log_audit("site_deleted", site_id=site_id, actor_email=actor_email, message=f"Deleted site #{site_id}")
        return deleted

    def add_subscriber(self, site_id: int, email: str, actor_email: str = "system") -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO subscribers (site_id, email, created_at) VALUES (?, ?, ?)",
                (site_id, email, now),
            )
        self.log_audit("subscriber_added", site_id=site_id, actor_email=actor_email, message=f"Added subscriber {email}")

    def remove_subscriber(self, site_id: int, email: str, actor_email: str = "system") -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM subscribers WHERE site_id = ? AND email = ?",
                (site_id, email),
            )
        self.log_audit("subscriber_removed", site_id=site_id, actor_email=actor_email, message=f"Removed subscriber {email}")

    def set_site_paused(self, site_id: int, paused: bool, actor_email: str = "system") -> Optional[MonitoredSite]:
        now = utc_now_iso()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            if not row:
                return None
            if paused:
                new_state = SiteState.PAUSED.value
            else:
                if not row["last_checked_at"]:
                    new_state = SiteState.NEW.value
                elif row["schedule_type"] == ScheduleType.FIXED_WINDOW.value:
                    new_state = SiteState.DORMANT.value
                else:
                    new_state = SiteState.PERIODIC.value
            conn.execute(
                "UPDATE sites SET state = ?, updated_at = ? WHERE id = ?",
                (new_state, now, site_id),
            )
            updated = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            site = self._row_to_site(conn, updated)
        self.log_audit(
            "site_paused" if paused else "site_resumed",
            site_id=site_id,
            actor_email=actor_email,
            message=f"Set site #{site_id} state to {site.state.value}",
        )
        return site

    def update_site_after_analysis(
        self,
        site_id: int,
        *,
        analysis: SiteAnalysisResult,
        state: SiteState,
        watch_window_start: Optional[str],
        watch_window_end: Optional[str],
        next_check_at: Optional[str],
        content_hash: str,
        changed: bool,
    ) -> MonitoredSite:
        now = utc_now_iso()
        tracked_urls = list(dict.fromkeys([u for u in analysis.tracked_urls if u]))
        with self._connect() as conn:
            existing = conn.execute("SELECT last_changed_at, display_name FROM sites WHERE id = ?", (site_id,)).fetchone()
            display_name = existing["display_name"] if existing and existing["display_name"] else (
                f"{analysis.jurisdiction} — {analysis.program_name}"
                if analysis.jurisdiction and analysis.program_name
                else analysis.program_name or analysis.entity_name
            )
            last_changed = now if changed else (existing["last_changed_at"] if existing else None)
            conn.execute(
                """
                UPDATE sites SET
                    display_name = ?,
                    entity_name = ?,
                    jurisdiction = ?,
                    program_name = ?,
                    state = ?,
                    assessment_status = ?,
                    schedule_type = ?,
                    recurrence = ?,
                    watch_window_start = ?,
                    watch_window_end = ?,
                    next_check_at = ?,
                    periodic_check_days = ?,
                    schedule_confidence = ?,
                    schedule_reasoning = ?,
                    tracked_urls_json = ?,
                    last_content_hash = ?,
                    last_checked_at = ?,
                    last_changed_at = ?,
                    consecutive_errors = 0,
                    last_error = '',
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    display_name[:200],
                    analysis.entity_name[:200],
                    analysis.jurisdiction[:120],
                    analysis.program_name[:200],
                    state.value,
                    analysis.assessment_status.value,
                    analysis.schedule.schedule_type.value,
                    analysis.schedule.recurrence.value,
                    watch_window_start,
                    watch_window_end,
                    next_check_at,
                    analysis.schedule.periodic_check_days,
                    analysis.schedule.confidence,
                    analysis.schedule.reasoning[:1000],
                    json.dumps(tracked_urls),
                    content_hash,
                    now,
                    last_changed,
                    now,
                    site_id,
                ),
            )
            row = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            return self._row_to_site(conn, row)

    def update_site_schedule_check(
        self,
        site_id: int,
        *,
        state: SiteState,
        next_check_at: Optional[str],
        watch_window_start: Optional[str] = None,
        watch_window_end: Optional[str] = None,
        content_hash: Optional[str] = None,
        mark_checked: bool = True,
    ) -> MonitoredSite:
        """Update state/check timestamps after a zero-LLM hash-unchanged check or window transition."""
        now = utc_now_iso()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            ws = watch_window_start if watch_window_start is not None else row["watch_window_start"]
            we = watch_window_end if watch_window_end is not None else row["watch_window_end"]
            ch = content_hash if content_hash is not None else row["last_content_hash"]
            checked_at = now if mark_checked else row["last_checked_at"]
            conn.execute(
                """
                UPDATE sites SET
                    state = ?,
                    watch_window_start = ?,
                    watch_window_end = ?,
                    next_check_at = ?,
                    last_content_hash = ?,
                    last_checked_at = ?,
                    consecutive_errors = 0,
                    last_error = '',
                    updated_at = ?
                WHERE id = ?
                """,
                (state.value, ws, we, next_check_at, ch, checked_at, now, site_id),
            )
            updated = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            return self._row_to_site(conn, updated)

    def record_site_error(self, site_id: int, error_message: str, retry_date: str) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            row = conn.execute("SELECT consecutive_errors, state FROM sites WHERE id = ?", (site_id,)).fetchone()
            errs = (row["consecutive_errors"] if row else 0) + 1
            # Keep NEW sites as NEW on first error so they retry cleanly, or mark ERROR after 3 failures
            current_state = row["state"] if row else SiteState.ERROR.value
            new_state = SiteState.ERROR.value if errs >= 3 else current_state
            conn.execute(
                """
                UPDATE sites SET
                    state = ?,
                    consecutive_errors = ?,
                    last_error = ?,
                    next_check_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (new_state, errs, error_message[:1000], retry_date, now, site_id),
            )
        self.log_audit("site_error", site_id=site_id, message=error_message[:500])

    def save_snapshot(
        self,
        site_id: int,
        *,
        content_hash: str,
        analysis: SiteAnalysisResult,
        pages_visited: int,
        llm_calls_used: int,
    ) -> SiteSnapshot:
        now = utc_now_iso()
        payload = analysis.model_dump_json()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO snapshots (
                    site_id, captured_at, content_hash, analysis_json,
                    official_announcement_verbatim, verbatim_source_url, verbatim_verified,
                    pages_visited, llm_calls_used
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    site_id,
                    now,
                    content_hash,
                    payload,
                    analysis.official_announcement_verbatim[:4000],
                    analysis.verbatim_source_url[:500],
                    1 if analysis.verbatim_verified else 0,
                    pages_visited,
                    llm_calls_used,
                ),
            )
            snap_id = int(cur.lastrowid)
        self.record_rate_history(site_id, snap_id, analysis, captured_at=now)
        return SiteSnapshot(
            id=snap_id,
            site_id=site_id,
            captured_at=now,
            content_hash=content_hash,
            analysis=analysis,
            pages_visited=pages_visited,
            llm_calls_used=llm_calls_used,
        )

    def record_rate_history(
        self,
        site_id: int,
        snapshot_id: Optional[int],
        analysis: SiteAnalysisResult,
        *,
        captured_at: str | None = None,
    ) -> None:
        """Persist current & site-archived historical rates into time-series `rate_history`."""
        ts = captured_at or utc_now_iso()
        existing = self.list_rate_history(site_id, limit=300)
        seen_keys = {
            (
                h.rate_name.strip().lower(),
                (h.effective_start or "").strip(),
                h.rate_value.strip().lower(),
            )
            for h in existing
        }
        with self._connect() as conn:
            for r in analysis.rates:
                key = (r.rate_name.strip().lower(), (r.effective_start or "").strip(), r.rate_value.strip().lower())
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                conn.execute(
                    """
                    INSERT INTO rate_history (
                        site_id, snapshot_id, captured_at, rate_name, rate_value, numeric_value,
                        unit, effective_start, effective_end, applies_to, verbatim_excerpt,
                        source_url, is_historical_backfill
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        site_id,
                        snapshot_id,
                        ts,
                        r.rate_name[:200],
                        r.rate_value[:160],
                        r.numeric_value,
                        r.unit,
                        r.effective_start,
                        r.effective_end,
                        r.applies_to[:300],
                        r.verbatim_excerpt[:1000],
                        r.source_url[:500],
                    ),
                )
            for hr in analysis.historical_rates[:20]:
                key = (hr.rate_name.strip().lower(), (hr.effective_start or "").strip(), hr.rate_value.strip().lower())
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                conn.execute(
                    """
                    INSERT INTO rate_history (
                        site_id, snapshot_id, captured_at, rate_name, rate_value, numeric_value,
                        unit, effective_start, effective_end, applies_to, verbatim_excerpt,
                        source_url, is_historical_backfill
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, 1)
                    """,
                    (
                        site_id,
                        snapshot_id,
                        ts,
                        hr.rate_name[:200],
                        hr.rate_value[:160],
                        hr.numeric_value,
                        hr.unit,
                        hr.effective_start,
                        hr.effective_end,
                        hr.applies_to[:300],
                        hr.source_url[:500],
                    ),
                )

    def list_rate_history(self, site_id: int, limit: int = 200) -> list[RateHistoryRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM rate_history
                WHERE site_id = ?
                ORDER BY COALESCE(effective_start, '') DESC, captured_at DESC
                LIMIT ?
                """,
                (site_id, limit),
            ).fetchall()
            return [
                RateHistoryRecord(
                    id=r["id"],
                    site_id=r["site_id"],
                    snapshot_id=r["snapshot_id"],
                    captured_at=r["captured_at"],
                    rate_name=r["rate_name"],
                    rate_value=r["rate_value"],
                    numeric_value=r["numeric_value"],
                    unit=r["unit"],
                    effective_start=r["effective_start"],
                    effective_end=r["effective_end"],
                    applies_to=r["applies_to"],
                    verbatim_excerpt=r["verbatim_excerpt"],
                    source_url=r["source_url"],
                    is_historical_backfill=bool(r["is_historical_backfill"]),
                )
                for r in rows
            ]

    def get_latest_snapshot(self, site_id: int) -> Optional[SiteSnapshot]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM snapshots WHERE site_id = ? ORDER BY id DESC LIMIT 1",
                (site_id,),
            ).fetchone()
            if not row:
                return None
            return SiteSnapshot(
                id=row["id"],
                site_id=row["site_id"],
                captured_at=row["captured_at"],
                content_hash=row["content_hash"],
                analysis=SiteAnalysisResult.model_validate_json(row["analysis_json"]),
                pages_visited=row["pages_visited"],
                llm_calls_used=row["llm_calls_used"],
            )

    def list_snapshots(self, site_id: int, limit: int = 20) -> list[SiteSnapshot]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM snapshots WHERE site_id = ? ORDER BY id DESC LIMIT ?",
                (site_id, limit),
            ).fetchall()
            return [
                SiteSnapshot(
                    id=r["id"],
                    site_id=r["site_id"],
                    captured_at=r["captured_at"],
                    content_hash=r["content_hash"],
                    analysis=SiteAnalysisResult.model_validate_json(r["analysis_json"]),
                    pages_visited=r["pages_visited"],
                    llm_calls_used=r["llm_calls_used"],
                )
                for r in rows
            ]

    def save_change_event(
        self,
        site_id: int,
        *,
        old_snapshot_id: Optional[int],
        new_snapshot_id: int,
        category: str,
        summary: str,
        changes: list[RateChangeItem],
        exact_verbatim_wording: str = "",
        verbatim_source_url: str = "",
        trend_report: Optional[TrendReport] = None,
        notified: bool = False,
        notification_details: str = "",
    ) -> ChangeEvent:
        now = utc_now_iso()
        changes_json = json.dumps([c.model_dump() for c in changes])
        trend_json = trend_report.model_dump_json() if trend_report else None
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO change_events (
                    site_id, detected_at, old_snapshot_id, new_snapshot_id,
                    category, summary, changes_json,
                    exact_verbatim_wording, verbatim_source_url, trend_report_json,
                    notified, notification_details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    site_id,
                    now,
                    old_snapshot_id,
                    new_snapshot_id,
                    category,
                    summary,
                    changes_json,
                    exact_verbatim_wording[:4000],
                    verbatim_source_url[:500],
                    trend_json,
                    1 if notified else 0,
                    notification_details[:1000],
                ),
            )
            ev_id = int(cur.lastrowid)
        return ChangeEvent(
            id=ev_id,
            site_id=site_id,
            detected_at=now,
            old_snapshot_id=old_snapshot_id,
            new_snapshot_id=new_snapshot_id,
            category=category,
            summary=summary,
            changes=changes,
            exact_verbatim_wording=exact_verbatim_wording[:4000],
            verbatim_source_url=verbatim_source_url[:500],
            trend_report=trend_report,
            notified=notified,
            notification_details=notification_details,
        )

    def mark_change_notified(self, event_id: int, notified: bool, details: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE change_events SET notified = ?, notification_details = ? WHERE id = ?",
                (1 if notified else 0, details[:1000], event_id),
            )

    def list_change_events(self, site_id: Optional[int] = None, limit: int = 30) -> list[ChangeEvent]:
        with self._connect() as conn:
            if site_id is not None:
                rows = conn.execute(
                    "SELECT * FROM change_events WHERE site_id = ? ORDER BY id DESC LIMIT ?",
                    (site_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM change_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            result: list[ChangeEvent] = []
            for r in rows:
                raw_changes = json.loads(r["changes_json"] or "[]")
                raw_trend = r["trend_report_json"]
                trend = TrendReport.model_validate_json(raw_trend) if raw_trend else None
                result.append(
                    ChangeEvent(
                        id=r["id"],
                        site_id=r["site_id"],
                        detected_at=r["detected_at"],
                        old_snapshot_id=r["old_snapshot_id"],
                        new_snapshot_id=r["new_snapshot_id"],
                        category=r["category"],
                        summary=r["summary"],
                        changes=[RateChangeItem.model_validate(c) for c in raw_changes],
                        exact_verbatim_wording=r["exact_verbatim_wording"] or "",
                        verbatim_source_url=r["verbatim_source_url"] or "",
                        trend_report=trend,
                        notified=bool(r["notified"]),
                        notification_details=r["notification_details"],
                    )
                )
            return result

    def increment_api_usage(self, input_tokens: int = 0, output_tokens: int = 0) -> int:
        today = datetime.now(timezone.utc).date().isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO api_usage (usage_date, request_count, input_tokens, output_tokens)
                VALUES (?, 1, ?, ?)
                ON CONFLICT(usage_date) DO UPDATE SET
                    request_count = request_count + 1,
                    input_tokens = input_tokens + excluded.input_tokens,
                    output_tokens = output_tokens + excluded.output_tokens
                """,
                (today, max(0, input_tokens), max(0, output_tokens)),
            )
            row = conn.execute(
                "SELECT request_count FROM api_usage WHERE usage_date = ?", (today,)
            ).fetchone()
            return int(row["request_count"]) if row else 1

    def get_today_api_usage(self) -> dict[str, int]:
        today = datetime.now(timezone.utc).date().isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT request_count, input_tokens, output_tokens FROM api_usage WHERE usage_date = ?",
                (today,),
            ).fetchone()
            if not row:
                return {"requests": 0, "input_tokens": 0, "output_tokens": 0}
            return {
                "requests": int(row["request_count"]),
                "input_tokens": int(row["input_tokens"]),
                "output_tokens": int(row["output_tokens"]),
            }

    def log_audit(
        self,
        event_type: str,
        message: str,
        *,
        site_id: Optional[int] = None,
        actor_email: str = "system",
        details: Optional[dict] = None,
    ) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (created_at, site_id, actor_email, event_type, message, details_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now, site_id, actor_email[:200], event_type, message[:1000], json.dumps(details or {})),
            )

    def list_audit_logs(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, site_id, actor_email, event_type, message, details_json FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "created_at": r["created_at"],
                    "site_id": r["site_id"],
                    "actor_email": r["actor_email"] or "system",
                    "event_type": r["event_type"],
                    "message": r["message"],
                    "details": json.loads(r["details_json"] or "{}"),
                }
                for r in rows
            ]
