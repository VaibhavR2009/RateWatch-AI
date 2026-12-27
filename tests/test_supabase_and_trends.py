"""Tests for Supabase HTTPS headers, invite-only Auth login, verbatim verification, and trend reports."""

from __future__ import annotations

import logging
import re
import time
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from ratewatch.agent.navigator import verify_and_ground_verbatim
from ratewatch.agent.trends import build_deterministic_trend_report
from ratewatch.auth.supabase_auth import AuthError, AuthSession
from ratewatch.config import Settings
from ratewatch.fetcher import FetchedDocument
from ratewatch.logging_utils import SecretRedactingFilter
from ratewatch.models import (
    AssessmentStatus,
    ChangeVerificationResult,
    HistoricalRatePoint,
    MonitoredSite,
    PostingSchedule,
    RateChangeItem,
    RateHistoryRecord,
    RateItem,
    RecurrenceType,
    ScheduleType,
    SiteAnalysisResult,
    SiteState,
)
from ratewatch.notifier.email import EmailNotifier
from ratewatch.storage.db import Database
from ratewatch.storage.supabase_store import SupabaseStore
from ratewatch.web.app import create_app


class TestSupabaseSecurityHeadersAndRedaction:
    def test_modern_sb_secret_key_uses_apikey_header_never_bearer(self) -> None:
        store = SupabaseStore(
            supabase_url="https://lbnycjbungbelbqqqkzm.supabase.co",
            api_key="sb_secret_TestSecretKey1234567890",
        )
        hdrs = store._headers()
        assert hdrs["apikey"] == "sb_secret_TestSecretKey1234567890"
        assert "Authorization" not in hdrs

    def test_user_rls_session_sends_publishable_apikey_and_user_jwt(self) -> None:
        store = SupabaseStore(
            supabase_url="https://lbnycjbungbelbqqqkzm.supabase.co",
            api_key="sb_publishable_TestPubKey1234567890",
            bearer_token="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signature123",
        )
        hdrs = store._headers()
        assert hdrs["apikey"] == "sb_publishable_TestPubKey1234567890"
        assert hdrs["Authorization"].startswith("Bearer eyJhbGci")

    def test_supabase_secrets_and_postgres_uris_are_redacted(self) -> None:
        filt = SecretRedactingFilter(["sb_secret_RealSecret123456"])
        rec = logging.LogRecord(
            name="ratewatch.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="key=sb_secret_RealSecret123456 uri=postgresql://postgres:MyPass99@db.example.supabase.co:5432/postgres",
            args=(),
            exc_info=None,
        )
        filt.filter(rec)
        assert "sb_secret_RealSecret123456" not in rec.msg
        assert "MyPass99" not in rec.msg


class TestInviteOnlySupabaseWebAuth:
    def test_supabase_login_keeps_jwt_server_side_and_disables_signup(self, tmp_path: Path) -> None:
        settings = Settings(
            data_dir=tmp_path / "data",
            db_path=tmp_path / "data" / "auth_test.db",
            supabase_url="https://lbnycjbungbelbqqqkzm.supabase.co",
            supabase_publishable_key="sb_publishable_TestKey1234567890",
            auth_mode="supabase",
            storage_backend="sqlite",
            allow_public_signup=False,
        )
        settings.ensure_directories()
        db = Database(settings.db_path)

        fake_auth = MagicMock()
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJlbWFpbCI6ImFsaWNlQGNvcnAuY29tIn0.secret_sig_xyz"
        fake_auth.sign_in_with_password.side_effect = lambda email, pw: (
            AuthSession(
                access_token=fake_jwt,
                refresh_token="refresh_tok_123",
                expires_at=time.time() + 3600,
                user_id="user-uuid-1",
                email="alice@corp.com",
            )
            if (email == "alice@corp.com" and pw == "StrongOfficePass!")
            else (_ for _ in ()).throw(AuthError("Invalid email or password"))
        )

        app = create_app(settings=settings, db=db, auth_client=fake_auth)
        client = TestClient(app, follow_redirects=False)

        # Login page shows Email + Password (invite-only, no signup route)
        login_page = client.get("/login")
        assert login_page.status_code == 200
        assert "Sign In with Supabase" in login_page.text
        assert "Public registration is disabled" in login_page.text
        assert client.get("/signup").status_code == 404

        # Wrong password rejected
        bad = client.post("/login", data={"email": "alice@corp.com", "password": "wrong"})
        assert bad.status_code == 303
        assert "err=" in bad.headers["location"]

        # Valid login sets HttpOnly SameSite=Strict opaque cookie WITHOUT leaking the Supabase JWT!
        ok = client.post("/login", data={"email": "alice@corp.com", "password": "StrongOfficePass!"})
        assert ok.status_code == 303
        assert ok.headers["location"] == "/"
        cookie_hdr = ok.headers["set-cookie"]
        assert "httponly" in cookie_hdr.lower()
        assert "samesite=strict" in cookie_hdr.lower()
        assert fake_jwt not in cookie_hdr

        # Dashboard renders authenticated user email
        dash = client.get("/")
        assert dash.status_code == 200
        assert "alice@corp.com" in dash.text

        # Sign out revokes session on Supabase Auth
        m = re.search(r'name="csrf_token"\s+value="([0-9a-f]{64})"', dash.text)
        assert m is not None
        out = client.post("/logout", data={"csrf_token": m.group(1)})
        assert out.status_code == 303
        fake_auth.sign_out.assert_called_once_with(fake_jwt)


class TestVerbatimGroundingAndTrendReports:
    def test_verbatim_verification_grounds_exact_source_text(self) -> None:
        official_text = (
            "Notice of Workers' Compensation Surcharge Rates\n"
            "Effective July 1, 2027, the Administrative Fund surcharge rate is 0.005800.\n"
            "New surcharge rates are posted each April to take effect on July 1."
        )
        doc = FetchedDocument(
            url="https://erd.dli.mt.gov/rates",
            final_url="https://erd.dli.mt.gov/rates",
            content_type="text/html",
            title="MT Rates",
            text=official_text,
        )
        # Case 1: Genuine verbatim quote matches -> stays intact and verified=True
        analysis_exact = SiteAnalysisResult(
            entity_name="MT DLI",
            jurisdiction="MT",
            program_name="WC Surcharges",
            rates=[RateItem(rate_name="Admin Fund", rate_value="0.005800", numeric_value=0.0058)],
            official_announcement_verbatim="Effective July 1, 2027, the Administrative Fund surcharge rate is 0.005800.",
        )
        verified1 = verify_and_ground_verbatim(analysis_exact, [doc])
        assert verified1.verbatim_verified is True
        assert "0.005800" in verified1.official_announcement_verbatim

        # Case 2: Paraphrased/hallucinated wording -> replaced with authentic unmodified text from source doc!
        analysis_paraphrased = SiteAnalysisResult(
            entity_name="MT DLI",
            jurisdiction="MT",
            program_name="WC Surcharges",
            rates=[RateItem(rate_name="Admin Fund", rate_value="0.005800", numeric_value=0.0058)],
            official_announcement_verbatim="Montana decided to bump the admin rate up a tiny bit next summer.",
        )
        verified2 = verify_and_ground_verbatim(analysis_paraphrased, [doc])
        assert verified2.verbatim_verified is True
        assert "Effective July 1, 2027, the Administrative Fund surcharge rate is 0.005800." in verified2.official_announcement_verbatim
        assert "bump the admin rate" not in verified2.official_announcement_verbatim

    def test_trend_report_and_email_include_brief_exact_wording_and_trends(self, tmp_path: Path) -> None:
        settings = Settings(
            data_dir=tmp_path / "data",
            db_path=tmp_path / "data" / "trend.db",
            smtp_enabled=False,
        )
        settings.ensure_directories()
        db = Database(settings.db_path)
        site, _ = db.upsert_site("https://erd.dli.mt.gov/rates", emails=["team@company.com"])

        old_analysis = SiteAnalysisResult(
            entity_name="Montana DLI",
            jurisdiction="Montana (MT)",
            program_name="Workers' Comp Surcharges",
            assessment_status=AssessmentStatus.ACTIVE,
            rates=[
                RateItem(
                    rate_name="Administrative Fund Surcharge",
                    rate_value="0.005441",
                    numeric_value=0.005441,
                    effective_start="2026-07-01",
                    source_url="https://erd.dli.mt.gov/rates",
                )
            ],
            historical_rates=[
                HistoricalRatePoint(
                    rate_name="Administrative Fund Surcharge",
                    rate_value="0.005100",
                    numeric_value=0.0051,
                    effective_start="2025-07-01",
                )
            ],
            schedule=PostingSchedule(
                schedule_type=ScheduleType.FIXED_WINDOW,
                next_watch_start="2027-04-01",
                next_watch_end="2027-04-30",
                recurrence=RecurrenceType.ANNUAL,
                reasoning="Posted every April for July 1 effective date.",
            ),
        )
        db.save_snapshot(site.id, content_hash="h1", analysis=old_analysis, pages_visited=1, llm_calls_used=2)

        new_analysis = old_analysis.model_copy(deep=True)
        new_analysis.rates[0].rate_value = "0.005800"
        new_analysis.rates[0].numeric_value = 0.0058
        new_analysis.rates[0].effective_start = "2027-07-01"
        new_analysis.rates[0].verbatim_excerpt = "Administrative Fund Premium Surcharge Rate effective 7/1/2027: 0.005800"
        new_analysis.official_announcement_verbatim = (
            "Official Notice: Effective July 1, 2027, the Administrative Fund Premium Surcharge Rate is 0.005800. "
            "<script>alert('xss')</script>"
        )
        new_analysis.verbatim_source_url = "https://erd.dli.mt.gov/rates"
        new_analysis.verbatim_verified = True
        new_analysis.executive_summary = "Montana increased the Administrative Fund surcharge from 0.005441 to 0.005800 effective July 1, 2027."
        db.save_snapshot(site.id, content_hash="h2", analysis=new_analysis, pages_visited=1, llm_calls_used=2)

        history = db.list_rate_history(site.id)
        assert len(history) == 3  # 2025 backfill + 2026 + 2027!

        diff = ChangeVerificationResult(
            material_change=True,
            change_category="rates_updated",
            summary="Administrative Fund Surcharge increased from 0.005441 to 0.005800 for FY2028.",
            changes=[
                RateChangeItem(
                    change_type="modified",
                    rate_name="Administrative Fund Surcharge",
                    old_value="0.005441",
                    new_value="0.005800",
                    new_effective="2027-07-01",
                )
            ],
        )

        trend = build_deterministic_trend_report(new_analysis, history, diff)
        assert trend.direction == "increasing"
        assert trend.records_analyzed == 3
        assert trend.key_metrics[0].historical_min == "0.0051"
        assert trend.key_metrics[0].historical_max == "0.0058"

        notifier = EmailNotifier(settings)
        delivery = notifier.send_rate_update_email(
            site=MonitoredSite(
                id=site.id,
                url=site.url,
                display_name="Montana (MT) — Workers' Comp Surcharges",
                state=SiteState.DORMANT,
                watch_window_start="2028-04-01",
                watch_window_end="2028-04-30",
                next_check_at="2028-04-01",
                schedule_reasoning="Posted every April for July 1 effective date.",
            ),
            old_analysis=old_analysis,
            new_analysis=new_analysis,
            diff=diff,
            recipients=["team@company.com"],
            trend_report=trend,
        )
        assert delivery.outbox_html_path is not None
        html = delivery.outbox_html_path.read_text(encoding="utf-8")
        # 1. Executive Brief present
        assert "Executive Brief" in html
        assert "0.005441" in html and "0.005800" in html
        # 2. Exact Official Wording present + XSS escaped!
        assert "Exact Official Wording" in html
        assert "VERBATIM VERIFIED" in html
        assert "Official Notice: Effective July 1, 2027" in html
        assert "<script>alert" not in html
        assert "&lt;script&gt;" in html
        # 3. Historical Trend Report present
        assert "Historical Trend Report" in html
        assert "0.0051" in html
