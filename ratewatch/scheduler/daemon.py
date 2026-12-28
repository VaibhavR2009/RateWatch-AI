"""Lightweight zero-privilege background scheduler daemon for locked-down office VMs."""

from __future__ import annotations

import asyncio
import logging
import signal
from datetime import datetime, timezone
from pathlib import Path

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from ratewatch.config import Settings
from ratewatch.models import SiteState
from ratewatch.scheduler.engine import MonitoringEngine
from ratewatch.security.files import LockBusyError
from ratewatch.storage.factory import StorageBackend

logger = logging.getLogger("ratewatch.scheduler.daemon")


def _write_heartbeat(data_dir: Path, note: str = "alive") -> None:
    hb = data_dir / "daemon.heartbeat"
    hb.write_text(f"{datetime.now(timezone.utc).isoformat()} | {note}\n", encoding="utf-8")


async def run_daemon(settings: Settings, db: StorageBackend, *, with_web_ui: bool = False) -> None:
    """Run the zero-privilege automatic scheduler loop (and optional localhost Web UI)."""
    engine = MonitoringEngine(settings, db)
    scheduler = AsyncIOScheduler()
    stop_event = asyncio.Event()

    async def daily_due_job() -> None:
        logger.info("Daemon triggered daily due-sites check.")
        try:
            report = await engine.run_due_sites(use_lock=True)
            _write_heartbeat(
                settings.data_dir,
                f"daily_run evaluated={report.sites_evaluated} updates={report.updates_detected} errors={report.errors}",
            )
            logger.info(
                "Daily run finished: evaluated=%d dormant_skipped=%d hash_skipped=%d llm=%d updates=%d emails=%d errors=%d",
                report.sites_evaluated,
                report.sites_skipped_dormant,
                report.sites_skipped_unchanged_hash,
                report.sites_analyzed_with_llm,
                report.updates_detected,
                report.emails_sent,
                report.errors,
            )
        except LockBusyError:
            logger.info("Skipping overlapping daemon run; another runner holds lock.")
        except Exception as exc:
            logger.exception("Daemon daily run failed: %s", exc)

    async def new_site_onboarding_job() -> None:
        """Automatically kick off initial discovery for any newly added sites within ~2 minutes."""
        new_sites = [s for s in db.list_sites() if s.state == SiteState.NEW]
        _write_heartbeat(settings.data_dir, f"heartbeat new_pending={len(new_sites)}")
        if not new_sites:
            return
        logger.info("Detected %d newly added site(s); launching automatic initial discovery.", len(new_sites))
        try:
            await engine.run_due_sites(site_ids=[s.id for s in new_sites], use_lock=True)
        except LockBusyError:
            logger.debug("Onboarding sweep deferred; lock busy.")
        except Exception as exc:
            logger.exception("Onboarding sweep failed: %s", exc)

    scheduler.add_job(
        daily_due_job,
        CronTrigger(hour=settings.daily_run_hour, minute=settings.daily_run_minute),
        id="daily_due_check",
        coalesce=True,
        misfire_grace_time=3600 * 6,
    )
    scheduler.add_job(
        new_site_onboarding_job,
        IntervalTrigger(minutes=2),
        id="new_site_onboarding",
        coalesce=True,
        max_instances=1,
    )
    scheduler.start()
    _write_heartbeat(settings.data_dir, "started")
    logger.info(
        "RateWatch daemon started. Daily check scheduled at %02d:%02d local time; NEW sites auto-analyzed every 2 min.",
        settings.daily_run_hour,
        settings.daily_run_minute,
    )

    # Catch-up run immediately on daemon startup (handles VM reboots cleanly)
    asyncio.create_task(daily_due_job())

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    if with_web_ui:
        import uvicorn
        from ratewatch.web.app import assert_port_available, create_app

        assert_port_available(settings.web_host, settings.web_port)
        app = create_app(settings=None)
        config = uvicorn.Config(
            app,
            host=settings.web_host,
            port=settings.web_port,
            log_level=settings.log_level.lower(),
        )
        server = uvicorn.Server(config)
        logger.info("Local Web Dashboard running at http://%s:%d", settings.web_host, settings.web_port)
        try:
            await server.serve()
        finally:
            scheduler.shutdown(wait=False)
    else:
        try:
            await stop_event.wait()
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            scheduler.shutdown(wait=False)
            logger.info("RateWatch daemon stopped cleanly.")
