"""Storage backend factory (Supabase HTTPS or local SQLite) and one-command SQLite -> Supabase migrator."""

from __future__ import annotations

import logging
from typing import Union

from ratewatch.config import Settings
from ratewatch.storage.db import Database
from ratewatch.storage.supabase_store import SupabaseStore

logger = logging.getLogger("ratewatch.storage.factory")

StorageBackend = Union[Database, SupabaseStore]


def create_storage(
    settings: Settings,
    *,
    user_access_token: str | None = None,
) -> StorageBackend:
    """Instantiate the configured backend cleanly.

    - When a Web UI user is logged into Supabase Auth (`user_access_token` present),
      connects to Supabase using `publishable_key` + `Authorization: Bearer <user_jwt>`
      so PostgreSQL RLS enforces authentication natively.
    - For CLI / background daemon (`user_access_token=None`), uses Supabase server
      secret key (`SUPABASE_SECRET_KEY`) when configured, otherwise falls back to local SQLite.
    """
    if user_access_token and settings.supabase_url:
        pub_key = settings.supabase_publishable_key.get_secret_value().strip()
        if pub_key:
            return SupabaseStore(
                supabase_url=settings.supabase_url,
                api_key=pub_key,
                bearer_token=user_access_token,
            )

    if settings.effective_storage_backend == "supabase":
        secret_key = settings.supabase_secret_key.get_secret_value().strip()
        if not secret_key:
            raise RuntimeError(
                "STORAGE_BACKEND=supabase requires SUPABASE_SECRET_KEY (sb_secret_...) in .env "
                "for background/CLI access."
            )
        return SupabaseStore(supabase_url=settings.supabase_url, api_key=secret_key)

    return Database(settings.db_path)


def migrate_sqlite_to_supabase(settings: Settings) -> dict[str, int]:
    """Copy existing local SQLite sites, subscribers, snapshots, rate_history, and events into Supabase."""
    secret_key = settings.supabase_secret_key.get_secret_value().strip()
    if not settings.supabase_url or not secret_key:
        raise RuntimeError(
            "Both SUPABASE_URL and SUPABASE_SECRET_KEY (sb_secret_...) must be set in .env to migrate."
        )

    local_db = Database(settings.db_path)
    remote = SupabaseStore(supabase_url=settings.supabase_url, api_key=secret_key)

    ok, msg = remote.health_check()
    if not ok:
        raise RuntimeError(
            f"Supabase schema check failed ({msg}). Apply supabase/migrations/001_ratewatch_schema.sql first."
        )

    stats = {"sites_migrated": 0, "snapshots_migrated": 0, "events_migrated": 0}
    local_sites = local_db.list_sites()

    for site in local_sites:
        remote_site, _ = remote.upsert_site(
            site.url,
            emails=site.subscribers,
            display_name=site.display_name,
            actor_email="sqlite_migration",
        )
        stats["sites_migrated"] += 1

        # Copy snapshots oldest-first so chronological history is preserved
        local_snaps = list(reversed(local_db.list_snapshots(site.id, limit=100)))
        existing_remote_snaps = remote.list_snapshots(remote_site.id, limit=100)
        existing_hashes = {(s.content_hash, s.captured_at[:19]) for s in existing_remote_snaps}

        snap_id_map: dict[int, int] = {}
        latest_analysis = None
        latest_hash = site.last_content_hash

        for snap in local_snaps:
            latest_analysis = snap.analysis
            latest_hash = snap.content_hash
            sig = (snap.content_hash, snap.captured_at[:19])
            if sig in existing_hashes:
                # Map to matching remote snapshot if already migrated
                match = next(
                    (rs for rs in existing_remote_snaps if (rs.content_hash, rs.captured_at[:19]) == sig),
                    None,
                )
                if match:
                    snap_id_map[snap.id] = match.id
                continue
            saved = remote.save_snapshot(
                remote_site.id,
                content_hash=snap.content_hash,
                analysis=snap.analysis,
                pages_visited=snap.pages_visited,
                llm_calls_used=snap.llm_calls_used,
            )
            snap_id_map[snap.id] = saved.id
            stats["snapshots_migrated"] += 1

        if latest_analysis is not None:
            remote.update_site_after_analysis(
                remote_site.id,
                analysis=latest_analysis,
                state=site.state,
                watch_window_start=site.watch_window_start,
                watch_window_end=site.watch_window_end,
                next_check_at=site.next_check_at,
                content_hash=latest_hash,
                changed=bool(site.last_changed_at),
            )

        # Copy change events oldest-first (skip if already migrated)
        local_events = list(reversed(local_db.list_change_events(site.id, limit=100)))
        remote_events = remote.list_change_events(remote_site.id, limit=100)
        existing_ev_sigs = {(e.category, e.summary[:120]) for e in remote_events}

        for ev in local_events:
            new_remote_snap = snap_id_map.get(ev.new_snapshot_id)
            if not new_remote_snap:
                continue
            if (ev.category, ev.summary[:120]) in existing_ev_sigs:
                continue
            remote.save_change_event(
                remote_site.id,
                old_snapshot_id=snap_id_map.get(ev.old_snapshot_id) if ev.old_snapshot_id else None,
                new_snapshot_id=new_remote_snap,
                category=ev.category,
                summary=ev.summary,
                changes=ev.changes,
                exact_verbatim_wording=ev.exact_verbatim_wording,
                verbatim_source_url=ev.verbatim_source_url,
                trend_report=ev.trend_report,
                notified=ev.notified,
                notification_details=ev.notification_details,
            )
            stats["events_migrated"] += 1

    remote.log_audit(
        "sqlite_migration_complete",
        f"Migrated {stats['sites_migrated']} site(s), {stats['snapshots_migrated']} snapshot(s), {stats['events_migrated']} event(s) from SQLite.",
        actor_email="sqlite_migration",
        details=stats,
    )
    return stats
