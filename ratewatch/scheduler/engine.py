"""Smart state machine: dormant until posting window -> daily watching -> stops immediately upon update."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from ratewatch.agent.differ import verify_rate_changes
from ratewatch.agent.llm import GeminiFreeClient, QuotaExhaustedError
from ratewatch.agent.navigator import SiteNavigationAgent
from ratewatch.agent.trends import TrendReportAgent
from ratewatch.config import Settings
from ratewatch.fetcher import SafeWebFetcher
from ratewatch.models import (
    MonitoredSite,
    PostingSchedule,
    RecurrenceType,
    RunReport,
    ScheduleType,
    SiteAnalysisResult,
    SiteState,
)
from ratewatch.notifier.email import EmailNotifier
from ratewatch.security.files import exclusive_run_lock
from ratewatch.storage.factory import StorageBackend

logger = logging.getLogger("ratewatch.scheduler.engine")


def _parse_iso(d: Optional[str]) -> Optional[date]:
    if not d:
        return None
    try:
        return date.fromisoformat(d[:10])
    except ValueError:
        return None


def _advance_date_by_recurrence(d: date, recurrence: RecurrenceType) -> date:
    """Advance a date forward by one posting cycle safely (handling leap days)."""
    if recurrence == RecurrenceType.QUARTERLY:
        return d + timedelta(days=91)
    if recurrence == RecurrenceType.SEMI_ANNUAL:
        return d + timedelta(days=182)
    # Default: annual (+1 year, clamping Feb 29 -> Feb 28)
    try:
        return d.replace(year=d.year + 1)
    except ValueError:
        return d.replace(year=d.year + 1, day=28)


@dataclass
class ScheduleDecision:
    state: SiteState
    watch_window_start: Optional[str]
    watch_window_end: Optional[str]
    next_check_at: str


def compute_schedule_from_analysis(
    schedule: PostingSchedule,
    *,
    today: date,
    just_updated: bool,
    previous_window_end: Optional[str] = None,
    default_periodic_days: int = 14,
) -> ScheduleDecision:
    """Translate an extracted PostingSchedule into a validated, deterministic next state.

    Key invariant:
    - If `just_updated=True`, we ALWAYS stop daily watching and transition to DORMANT
      until the NEXT future cycle's watch_window_start (e.g., if an April update was caught
      on April 5, 2027, next watch window MUST be April 2028, NOT April 2027!).
    """
    if schedule.schedule_type == ScheduleType.FIXED_WINDOW:
        ws = _parse_iso(schedule.next_watch_start)
        we = _parse_iso(schedule.next_watch_end)
        eff = _parse_iso(schedule.expected_effective_date)

        # If the model gave an expected effective date but omitted watch_start, start 45 days early
        if ws is None and eff is not None:
            ws = eff - timedelta(days=45)
            we = eff + timedelta(days=10)

        if ws is not None:
            if we is None or we < ws:
                we = ws + timedelta(days=30)

            window_len = max(7, min((we - ws).days, 120))
            we = ws + timedelta(days=window_len)

            prev_end = _parse_iso(previous_window_end)
            # If we JUST caught an update, ensure the new window is strictly AFTER today (and past current window)
            if just_updated:
                cutoff = max(today, prev_end) if prev_end else today
                guard = 0
                while ws <= cutoff and guard < 8:
                    ws = _advance_date_by_recurrence(ws, schedule.recurrence)
                    we = ws + timedelta(days=window_len)
                    guard += 1
                return ScheduleDecision(
                    state=SiteState.DORMANT,
                    watch_window_start=ws.isoformat(),
                    watch_window_end=we.isoformat(),
                    next_check_at=ws.isoformat(),
                )

            # For initial discovery or unchanged check: if the entire window is already in the past, roll forward
            guard = 0
            while we < today and guard < 8:
                ws = _advance_date_by_recurrence(ws, schedule.recurrence)
                we = ws + timedelta(days=window_len)
                guard += 1

            if today < ws:
                return ScheduleDecision(
                    state=SiteState.DORMANT,
                    watch_window_start=ws.isoformat(),
                    watch_window_end=we.isoformat(),
                    next_check_at=ws.isoformat(),
                )
            # Currently inside [ws, we] -> active daily watching!
            tomorrow = today + timedelta(days=1)
            return ScheduleDecision(
                state=SiteState.WATCHING,
                watch_window_start=ws.isoformat(),
                watch_window_end=we.isoformat(),
                next_check_at=tomorrow.isoformat(),
            )

    # Event-driven / periodic / unknown schedule -> low-frequency zero-cost hash monitoring
    interval = max(1, min(schedule.periodic_check_days or default_periodic_days, 90))
    next_date = today + timedelta(days=interval)
    return ScheduleDecision(
        state=SiteState.PERIODIC,
        watch_window_start=None,
        watch_window_end=None,
        next_check_at=next_date.isoformat(),
    )


def compute_next_state_when_unchanged(
    site: MonitoredSite,
    *,
    today: date,
    extended_watch_days: int = 45,
    extended_watch_interval_days: int = 3,
    default_periodic_days: int = 14,
) -> ScheduleDecision:
    """Determine next check date when a due check found NO material rate update."""
    ws = _parse_iso(site.watch_window_start)
    we = _parse_iso(site.watch_window_end)

    if site.state in {SiteState.WATCHING, SiteState.DORMANT} and ws and we:
        if today < ws:
            return ScheduleDecision(
                state=SiteState.DORMANT,
                watch_window_start=ws.isoformat(),
                watch_window_end=we.isoformat(),
                next_check_at=ws.isoformat(),
            )
        if today < we:
            # Stay in daily WATCHING mode until watch_window_end
            return ScheduleDecision(
                state=SiteState.WATCHING,
                watch_window_start=ws.isoformat(),
                watch_window_end=we.isoformat(),
                next_check_at=(today + timedelta(days=1)).isoformat(),
            )
        # Reached or passed watch_window_end without update -> enter EXTENDED_WATCH grace period
        return ScheduleDecision(
            state=SiteState.EXTENDED_WATCH,
            watch_window_start=ws.isoformat(),
            watch_window_end=we.isoformat(),
            next_check_at=(today + timedelta(days=extended_watch_interval_days)).isoformat(),
        )

    if site.state == SiteState.EXTENDED_WATCH and ws and we:
        grace_deadline = we + timedelta(days=extended_watch_days)
        if today < grace_deadline:
            return ScheduleDecision(
                state=SiteState.EXTENDED_WATCH,
                watch_window_start=ws.isoformat(),
                watch_window_end=we.isoformat(),
                next_check_at=(today + timedelta(days=extended_watch_interval_days)).isoformat(),
            )
        # Grace period exhausted without change -> roll window forward to next cycle and sleep!
        window_len = max(7, (we - ws).days)
        next_ws = _advance_date_by_recurrence(ws, site.recurrence)
        while next_ws <= today:
            next_ws = _advance_date_by_recurrence(next_ws, site.recurrence)
        next_we = next_ws + timedelta(days=window_len)
        return ScheduleDecision(
            state=SiteState.DORMANT,
            watch_window_start=next_ws.isoformat(),
            watch_window_end=next_we.isoformat(),
            next_check_at=next_ws.isoformat(),
        )

    # Periodic / fallback
    interval = max(1, min(site.periodic_check_days or default_periodic_days, 90))
    return ScheduleDecision(
        state=SiteState.PERIODIC,
        watch_window_start=None,
        watch_window_end=None,
        next_check_at=(today + timedelta(days=interval)).isoformat(),
    )


def is_site_due(site: MonitoredSite, today: date) -> bool:
    """Return True strictly when a site should be checked on `today`."""
    if site.state == SiteState.PAUSED:
        return False
    if site.state == SiteState.NEW:
        return True

    # Guard: never check the same non-NEW site more than once per calendar day during automatic runs
    if site.last_checked_at:
        try:
            last_day = datetime.fromisoformat(site.last_checked_at).date()
            if last_day >= today:
                return False
        except ValueError:
            pass

    ws = _parse_iso(site.watch_window_start)
    we = _parse_iso(site.watch_window_end)
    next_chk = _parse_iso(site.next_check_at)

    if site.state == SiteState.DORMANT:
        # Wake up as soon as watch_window_start arrives!
        if ws and today >= ws:
            return True
        if next_chk and today >= next_chk:
            return True
        return False

    if site.state == SiteState.WATCHING:
        # Daily checks during the active window (and transition check if past window_end)
        if next_chk and today < next_chk:
            return False
        return True

    if site.state in {SiteState.EXTENDED_WATCH, SiteState.PERIODIC, SiteState.ERROR}:
        if next_chk is None or today >= next_chk:
            return True
        return False

    return False


class MonitoringEngine:
    """Orchestrates due-site checks, zero-LLM hash short-circuiting, LLM navigation, and emails."""

    def __init__(
        self,
        settings: Settings,
        db: StorageBackend,
        *,
        llm: GeminiFreeClient | None = None,
        notifier: EmailNotifier | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.llm = llm or GeminiFreeClient(settings, db)
        self.agent = SiteNavigationAgent(settings, self.llm)
        self.trend_agent = TrendReportAgent(self.llm)
        self.notifier = notifier or EmailNotifier(settings)

    def _effective_recipients(self, site: MonitoredSite) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for e in [*site.subscribers, *self.settings.default_notify_emails_list]:
            if e and e not in seen:
                seen.add(e)
                out.append(e)
        return out

    async def process_site(
        self,
        site: MonitoredSite,
        *,
        fetcher: SafeWebFetcher,
        today: date | None = None,
        force_llm: bool = False,
    ) -> dict:
        """Process a single site: initial discovery OR due watch-window check."""
        ref_today = today or date.today()
        latest_snap = self.db.get_latest_snapshot(site.id)
        is_initial = latest_snap is None or site.state == SiteState.NEW

        # Zero-cost content-hash pre-check for returning sites (saves free-tier Gemini quota!)
        if not is_initial and not force_llm:
            fp_hash, _ = await fetcher.compute_tracked_fingerprint(site.url, site.tracked_urls)
            if fp_hash == site.last_content_hash:
                decision = compute_next_state_when_unchanged(
                    site,
                    today=ref_today,
                    extended_watch_days=self.settings.extended_watch_days,
                    extended_watch_interval_days=self.settings.extended_watch_interval_days,
                    default_periodic_days=self.settings.default_periodic_days,
                )
                self.db.update_site_schedule_check(
                    site.id,
                    state=decision.state,
                    next_check_at=decision.next_check_at,
                    watch_window_start=decision.watch_window_start,
                    watch_window_end=decision.watch_window_end,
                    mark_checked=True,
                )
                self.db.log_audit(
                    "check_unchanged_hash",
                    f"No page/link changes for {site.url}; skipped LLM (state={decision.state.value}, next={decision.next_check_at})",
                    site_id=site.id,
                )
                return {
                    "site_id": site.id,
                    "url": site.url,
                    "status": "unchanged_hash",
                    "state": decision.state.value,
                    "next_check_at": decision.next_check_at,
                    "llm_calls": 0,
                }

        # Run full autonomous Gemini navigation & extraction
        nav_result = await self.agent.analyze_site(
            site.url,
            fetcher=fetcher,
            today=ref_today,
            known_tracked_urls=site.tracked_urls,
        )
        analysis = nav_result.analysis

        if is_initial:
            snap = self.db.save_snapshot(
                site.id,
                content_hash=nav_result.combined_content_hash,
                analysis=analysis,
                pages_visited=nav_result.pages_visited,
                llm_calls_used=nav_result.llm_calls_used,
            )
            sched = compute_schedule_from_analysis(
                analysis.schedule,
                today=ref_today,
                just_updated=False,
                default_periodic_days=self.settings.default_periodic_days,
            )
            updated_site = self.db.update_site_after_analysis(
                site.id,
                analysis=analysis,
                state=sched.state,
                watch_window_start=sched.watch_window_start,
                watch_window_end=sched.watch_window_end,
                next_check_at=sched.next_check_at,
                content_hash=nav_result.combined_content_hash,
                changed=True,
            )
            event = self.db.save_change_event(
                site.id,
                old_snapshot_id=None,
                new_snapshot_id=snap.id,
                category="initial_discovery",
                summary=analysis.executive_summary or f"Initial baseline captured ({len(analysis.rates)} rates).",
                changes=[],
                exact_verbatim_wording=analysis.official_announcement_verbatim,
                verbatim_source_url=analysis.verbatim_source_url or site.url,
            )

            emailed = False
            recipients = self._effective_recipients(updated_site)
            if self.settings.notify_on_initial_discovery and recipients:
                delivery = self.notifier.send_initial_baseline_email(
                    site=updated_site,
                    analysis=analysis,
                    recipients=recipients,
                )
                emailed = delivery.sent
                self.db.mark_change_notified(event.id, delivery.sent, delivery.details)

            self.db.log_audit(
                "initial_discovery_complete",
                f"Indexed {site.url}: {len(analysis.rates)} rate(s), state={sched.state.value}, next={sched.next_check_at}",
                site_id=site.id,
                details={
                    "pages_visited": nav_result.pages_visited,
                    "llm_calls": nav_result.llm_calls_used,
                    "model": nav_result.model_used,
                },
            )
            return {
                "site_id": site.id,
                "url": site.url,
                "status": "initial_discovery",
                "state": sched.state.value,
                "next_check_at": sched.next_check_at,
                "rates_count": len(analysis.rates),
                "llm_calls": nav_result.llm_calls_used,
                "emailed": emailed,
            }

        # Returning site whose page fingerprint changed -> verify whether rates actually changed
        assert latest_snap is not None
        diff = await verify_rate_changes(latest_snap.analysis, analysis, llm=self.llm)

        if diff.material_change:
            snap = self.db.save_snapshot(
                site.id,
                content_hash=nav_result.combined_content_hash,
                analysis=analysis,
                pages_visited=nav_result.pages_visited,
                llm_calls_used=nav_result.llm_calls_used,
            )
            # Generate Gemini Historical Trend Report from all stored Supabase/SQLite rate_history!
            rate_history = self.db.list_rate_history(site.id, limit=200)
            self.trend_agent.llm = self.llm
            trend_report = await self.trend_agent.generate_trend_report(
                analysis=analysis,
                history=rate_history,
                diff=diff,
            )

            # CRITICAL: Stop daily watching immediately and advance cleanly to next future cycle!
            sched = compute_schedule_from_analysis(
                analysis.schedule,
                today=ref_today,
                just_updated=True,
                previous_window_end=site.watch_window_end,
                default_periodic_days=self.settings.default_periodic_days,
            )
            updated_site = self.db.update_site_after_analysis(
                site.id,
                analysis=analysis,
                state=sched.state,
                watch_window_start=sched.watch_window_start,
                watch_window_end=sched.watch_window_end,
                next_check_at=sched.next_check_at,
                content_hash=nav_result.combined_content_hash,
                changed=True,
            )
            event = self.db.save_change_event(
                site.id,
                old_snapshot_id=latest_snap.id,
                new_snapshot_id=snap.id,
                category=diff.change_category,
                summary=diff.summary,
                changes=diff.changes,
                exact_verbatim_wording=analysis.official_announcement_verbatim,
                verbatim_source_url=analysis.verbatim_source_url or site.url,
                trend_report=trend_report,
            )

            recipients = self._effective_recipients(updated_site)
            emailed = False
            if recipients:
                delivery = self.notifier.send_rate_update_email(
                    site=updated_site,
                    old_analysis=latest_snap.analysis,
                    new_analysis=analysis,
                    diff=diff,
                    recipients=recipients,
                    trend_report=trend_report,
                )
                emailed = delivery.sent
                self.db.mark_change_notified(event.id, delivery.sent, delivery.details)

            self.db.log_audit(
                "rates_updated",
                f"Rate update confirmed on {site.url}: {diff.summary} -> now {sched.state.value} until {sched.next_check_at}",
                site_id=site.id,
                details={"changes": len(diff.changes), "emailed": emailed},
            )
            return {
                "site_id": site.id,
                "url": site.url,
                "status": "rates_updated",
                "state": sched.state.value,
                "next_check_at": sched.next_check_at,
                "changes_count": len(diff.changes),
                "llm_calls": nav_result.llm_calls_used,
                "emailed": emailed,
            }

        # Backfill historical archive rows and missing verbatim wording on explicit forced refreshes
        if analysis.historical_rates:
            self.db.record_rate_history(site.id, latest_snap.id, analysis)
        if force_llm and not latest_snap.analysis.official_announcement_verbatim and analysis.official_announcement_verbatim:
            self.db.save_snapshot(
                site.id,
                content_hash=nav_result.combined_content_hash,
                analysis=analysis,
                pages_visited=nav_result.pages_visited,
                llm_calls_used=nav_result.llm_calls_used,
            )

        # Cosmetic / non-material change -> record new hash to avoid re-calling LLM tomorrow, stay on schedule
        if diff.change_category == "schedule_updated":
            sched = compute_schedule_from_analysis(
                analysis.schedule,
                today=ref_today,
                just_updated=False,
                default_periodic_days=self.settings.default_periodic_days,
            )
            self.db.update_site_after_analysis(
                site.id,
                analysis=analysis,
                state=sched.state,
                watch_window_start=sched.watch_window_start,
                watch_window_end=sched.watch_window_end,
                next_check_at=sched.next_check_at,
                content_hash=nav_result.combined_content_hash,
                changed=False,
            )
        else:
            sched = compute_next_state_when_unchanged(
                site,
                today=ref_today,
                extended_watch_days=self.settings.extended_watch_days,
                extended_watch_interval_days=self.settings.extended_watch_interval_days,
                default_periodic_days=self.settings.default_periodic_days,
            )
            self.db.update_site_schedule_check(
                site.id,
                state=sched.state,
                next_check_at=sched.next_check_at,
                watch_window_start=sched.watch_window_start,
                watch_window_end=sched.watch_window_end,
                content_hash=nav_result.combined_content_hash,
                mark_checked=True,
            )

        self.db.log_audit(
            "check_cosmetic_change",
            f"Page changed on {site.url}, verified NO material rate update (state={sched.state.value}, next={sched.next_check_at})",
            site_id=site.id,
        )
        return {
            "site_id": site.id,
            "url": site.url,
            "status": "no_material_change",
            "state": sched.state.value,
            "next_check_at": sched.next_check_at,
            "llm_calls": nav_result.llm_calls_used,
            "emailed": False,
        }

    async def run_due_sites(
        self,
        *,
        today: date | None = None,
        site_ids: list[int] | None = None,
        force_llm: bool = False,
        use_lock: bool = True,
    ) -> RunReport:
        """Evaluate all monitored sites and process only those that are due (or explicitly targeted)."""
        started = datetime.now(timezone.utc)
        ref_today = today or date.today()
        report = RunReport(started_at=started, finished_at=started)

        async def _execute() -> RunReport:
            all_sites = self.db.list_sites()
            if site_ids is not None:
                target_set = set(site_ids)
                candidates = [s for s in all_sites if s.id in target_set]
                due_sites = candidates
            else:
                due_sites = []
                for s in all_sites:
                    if is_site_due(s, ref_today):
                        due_sites.append(s)
                    else:
                        report.sites_skipped_dormant += 1

            report.sites_evaluated = len(due_sites)
            if not due_sites:
                report.finished_at = datetime.now(timezone.utc)
                return report

            sem = asyncio.Semaphore(self.settings.max_concurrency)
            async with SafeWebFetcher(self.settings) as fetcher:

                async def _worker(s: MonitoredSite) -> dict:
                    async with sem:
                        try:
                            return await self.process_site(
                                s,
                                fetcher=fetcher,
                                today=ref_today,
                                force_llm=force_llm,
                            )
                        except QuotaExhaustedError as exc:
                            logger.warning("Daily Gemini quota reached; deferring %s to tomorrow.", s.url)
                            retry_date = (ref_today + timedelta(days=1)).isoformat()
                            self.db.record_site_error(s.id, str(exc), retry_date)
                            return {"site_id": s.id, "url": s.url, "status": "quota_deferred", "error": str(exc)}
                        except Exception as exc:
                            logger.exception("Error processing site #%d (%s): %s", s.id, s.url, exc)
                            retry_date = (ref_today + timedelta(days=1)).isoformat()
                            self.db.record_site_error(s.id, str(exc), retry_date)
                            return {"site_id": s.id, "url": s.url, "status": "error", "error": str(exc)}

                results = await asyncio.gather(*(_worker(s) for s in due_sites))

            for res in results:
                report.details.append(res)
                st = res.get("status")
                if st == "unchanged_hash":
                    report.sites_skipped_unchanged_hash += 1
                elif st in {"initial_discovery", "rates_updated", "no_material_change"}:
                    report.sites_analyzed_with_llm += 1
                    if st == "rates_updated":
                        report.updates_detected += 1
                    if res.get("emailed"):
                        report.emails_sent += 1
                elif st in {"error", "quota_deferred"}:
                    report.errors += 1

            report.finished_at = datetime.now(timezone.utc)
            return report

        if use_lock:
            with exclusive_run_lock(self.settings.lock_file_path, timeout_seconds=5.0):
                return await _execute()
        return await _execute()
