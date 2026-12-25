"""State machine tests: Dormant -> April daily watching -> stops immediately on update -> Extended watch -> Periodic."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from ratewatch.config import Settings
from ratewatch.fetcher import FetchedDocument
from ratewatch.models import (
    AssessmentStatus,
    MonitoredSite,
    PostingSchedule,
    RateItem,
    RecurrenceType,
    ScheduleType,
    SiteAnalysisResult,
    SiteState,
)
from ratewatch.scheduler.engine import (
    MonitoringEngine,
    compute_next_state_when_unchanged,
    compute_schedule_from_analysis,
    is_site_due,
)
from ratewatch.storage.db import Database


def _make_april_analysis(rate_val: str = "2.50%", eff_year: int = 2026, next_year: int = 2027) -> SiteAnalysisResult:
    return SiteAnalysisResult(
        entity_name="Example State Dept of Labor",
        jurisdiction="Example (EX)",
        program_name="Assessment Surcharge",
        assessment_status=AssessmentStatus.ACTIVE,
        rates=[
            RateItem(
                rate_name="Assessment Surcharge",
                rate_value=rate_val,
                numeric_value=float(rate_val.rstrip("%")),
                unit="percent",
                effective_start=f"{eff_year}-07-01",
                effective_end=f"{eff_year + 1}-06-30",
                source_url="https://example.gov/rates",
            )
        ],
        schedule=PostingSchedule(
            schedule_type=ScheduleType.FIXED_WINDOW,
            next_watch_start=f"{next_year}-04-01",
            next_watch_end=f"{next_year}-04-30",
            expected_effective_date=f"{next_year}-07-01",
            recurrence=RecurrenceType.ANNUAL,
            confidence="high",
            reasoning="Rates are announced annually in April for the upcoming July 1 fiscal year.",
        ),
        tracked_urls=["https://example.gov/rates"],
        executive_summary=f"Current surcharge is {rate_val}; next update posted in April {next_year}.",
    )


def test_dormant_until_april_then_daily_then_stops_immediately_upon_update() -> None:
    # 1. Initial discovery in Dec 2026 -> site posts in April 2027
    analysis_2026 = _make_april_analysis("2.50%", eff_year=2026, next_year=2027)
    dec_decision = compute_schedule_from_analysis(
        analysis_2026.schedule,
        today=date(2026, 12, 25),
        just_updated=False,
    )
    assert dec_decision.state == SiteState.DORMANT
    assert dec_decision.watch_window_start == "2027-04-01"
    assert dec_decision.watch_window_end == "2027-04-30"
    assert dec_decision.next_check_at == "2027-04-01"

    site = MonitoredSite(
        id=1,
        url="https://example.gov/rates",
        state=dec_decision.state,
        schedule_type=ScheduleType.FIXED_WINDOW,
        recurrence=RecurrenceType.ANNUAL,
        watch_window_start=dec_decision.watch_window_start,
        watch_window_end=dec_decision.watch_window_end,
        next_check_at=dec_decision.next_check_at,
        last_checked_at="2026-12-25T15:00:00+00:00",
    )

    # 2. Completely DORMANT throughout Jan, Feb, Mar 2027 (ZERO checks!)
    assert is_site_due(site, date(2027, 1, 15)) is False
    assert is_site_due(site, date(2027, 3, 31)) is False

    # 3. Wakes up automatically on April 1, 2027!
    assert is_site_due(site, date(2027, 4, 1)) is True

    # 4. On April 1, no change yet -> transitions to WATCHING, next check is April 2 (daily!)
    day1 = compute_next_state_when_unchanged(site, today=date(2027, 4, 1))
    assert day1.state == SiteState.WATCHING
    assert day1.next_check_at == "2027-04-02"

    site.state = day1.state
    site.next_check_at = day1.next_check_at
    site.last_checked_at = "2027-04-01T08:00:00+00:00"
    assert is_site_due(site, date(2027, 4, 1)) is False  # Already checked today
    assert is_site_due(site, date(2027, 4, 2)) is True   # Checks again tomorrow

    # 5. On April 6, 2027, NEW rate is posted! Even if LLM accidentally still mentions April 2027,
    #    just_updated=True forces advancement to April 2028 and IMMEDIATE DORMANT stop!
    after_update = compute_schedule_from_analysis(
        analysis_2026.schedule,  # Deliberately still has 2027-04-01 to verify programmatic roll-forward guard!
        today=date(2027, 4, 6),
        just_updated=True,
        previous_window_end="2027-04-30",
    )
    assert after_update.state == SiteState.DORMANT
    assert after_update.watch_window_start == "2028-04-01"
    assert after_update.watch_window_end == "2028-04-30"
    assert after_update.next_check_at == "2028-04-01"

    site.state = after_update.state
    site.watch_window_start = after_update.watch_window_start
    site.watch_window_end = after_update.watch_window_end
    site.next_check_at = after_update.next_check_at
    site.last_checked_at = "2027-04-06T08:00:00+00:00"

    # Stopped searching daily on April 7, 2027!
    assert is_site_due(site, date(2027, 4, 7)) is False
    assert is_site_due(site, date(2027, 4, 30)) is False
    assert is_site_due(site, date(2028, 3, 31)) is False
    assert is_site_due(site, date(2028, 4, 1)) is True


def test_extended_watch_grace_period_when_agency_posts_late() -> None:
    site = MonitoredSite(
        id=2,
        url="https://example.gov/rates",
        state=SiteState.WATCHING,
        schedule_type=ScheduleType.FIXED_WINDOW,
        recurrence=RecurrenceType.ANNUAL,
        watch_window_start="2027-04-01",
        watch_window_end="2027-04-30",
        next_check_at="2027-04-30",
    )
    # April 30 passes without update -> enters EXTENDED_WATCH every 3 days
    grace = compute_next_state_when_unchanged(
        site,
        today=date(2027, 4, 30),
        extended_watch_days=45,
        extended_watch_interval_days=3,
    )
    assert grace.state == SiteState.EXTENDED_WATCH
    assert grace.next_check_at == "2027-05-03"

    # Once 45-day grace period expires without update (June 15), sleeps cleanly until April 2028
    site.state = SiteState.EXTENDED_WATCH
    expired = compute_next_state_when_unchanged(
        site,
        today=date(2027, 6, 15),
        extended_watch_days=45,
        extended_watch_interval_days=3,
    )
    assert expired.state == SiteState.DORMANT
    assert expired.watch_window_start == "2028-04-01"


@pytest.mark.asyncio
async def test_engine_end_to_end_zero_llm_hash_skip_and_update_email(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "test.db",
        smtp_enabled=False,
        notify_on_initial_discovery=True,
    )
    settings.ensure_directories()
    db = Database(settings.db_path)
    site, _ = db.upsert_site("https://example.gov/rates", emails=["alerts@company.com"])

    engine = MonitoringEngine(settings, db)

    # Mock fetcher + navigator
    fake_fetcher = AsyncMock()
    nav_initial = _make_april_analysis("2.50%", eff_year=2026, next_year=2027)
    nav_updated = _make_april_analysis("2.85%", eff_year=2027, next_year=2028)

    from ratewatch.agent.navigator import NavigationRunResult

    engine.agent.analyze_site = AsyncMock(
        return_value=NavigationRunResult(
            analysis=nav_initial,
            combined_content_hash="hash_v1",
            pages_visited=2,
            llm_calls_used=2,
            visited_urls=["https://example.gov/rates"],
            model_used="gemini-2.5-flash",
        )
    )

    # Day 0: Initial discovery in Dec 2026
    res0 = await engine.process_site(site, fetcher=fake_fetcher, today=date(2026, 12, 25))
    assert res0["status"] == "initial_discovery"
    assert res0["state"] == "DORMANT"
    assert res0["next_check_at"] == "2027-04-01"

    # Day 1 of April watch (unchanged hash -> ZERO LLM calls!)
    refreshed = db.get_site(site.id)
    assert refreshed is not None
    fake_fetcher.compute_tracked_fingerprint = AsyncMock(return_value=("hash_v1", []))
    engine.agent.analyze_site.reset_mock()

    res1 = await engine.process_site(refreshed, fetcher=fake_fetcher, today=date(2027, 4, 1))
    assert res1["status"] == "unchanged_hash"
    assert res1["llm_calls"] == 0
    assert res1["state"] == "WATCHING"
    assert res1["next_check_at"] == "2027-04-02"
    engine.agent.analyze_site.assert_not_called()

    # Day 5 of April watch -> page hash changes AND rate jumps from 2.50% to 2.85%!
    refreshed2 = db.get_site(site.id)
    assert refreshed2 is not None
    fake_fetcher.compute_tracked_fingerprint = AsyncMock(return_value=("hash_v2", []))
    engine.agent.analyze_site = AsyncMock(
        return_value=NavigationRunResult(
            analysis=nav_updated,
            combined_content_hash="hash_v2",
            pages_visited=2,
            llm_calls_used=2,
            visited_urls=["https://example.gov/rates"],
            model_used="gemini-2.5-flash",
        )
    )
    # Run diff verifier deterministically (llm=None fallback or mocked llm)
    engine.llm = None  # triggers deterministic diff fallback cleanly without network

    res2 = await engine.process_site(refreshed2, fetcher=fake_fetcher, today=date(2027, 4, 5))
    assert res2["status"] == "rates_updated"
    assert res2["state"] == "DORMANT"
    assert res2["next_check_at"] == "2028-04-01"

    # Verify outbox preview email was generated with 2.50% -> 2.85%
    outbox_files = list(settings.outbox_dir.glob("*update_site1*.html"))
    assert len(outbox_files) == 1
    email_html = outbox_files[0].read_text(encoding="utf-8")
    assert "2.50%" in email_html
    assert "2.85%" in email_html
    assert "2028-04-01" in email_html
