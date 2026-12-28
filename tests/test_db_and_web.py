"""Tests for SQLite store and localhost Web Dashboard authentication, CSRF, and SSRF filtering."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from ratewatch.config import Settings
from ratewatch.storage.db import Database
from ratewatch.web.app import create_app


def test_web_dashboard_auth_csrf_headers_and_ssrf(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "web_test.db",
        web_access_token="test-super-secret-token-1234567890abcdef",
        smtp_enabled=False,
    )
    settings.ensure_directories()
    db = Database(settings.db_path)
    app = create_app(settings=settings, db=db)

    client = TestClient(app, follow_redirects=False)

    # 1. Unauthenticated access redirects to /login and carries strict security headers
    r = client.get("/")
    assert r.status_code == 303
    assert r.headers["location"] == "/login"
    assert "script-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"

    # 2. Wrong token fails
    bad_login = client.post("/login", data={"token": "wrong-token"})
    assert bad_login.status_code == 303
    assert "err=" in bad_login.headers["location"]

    # 3. Valid token sets HttpOnly SameSite=Strict cookie
    ok_login = client.post("/login", data={"token": "test-super-secret-token-1234567890abcdef"})
    assert ok_login.status_code == 303
    assert ok_login.headers["location"] == "/"
    set_cookie = ok_login.headers["set-cookie"].lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie

    # 4. Authenticated dashboard returns 200 with CSRF token
    dash = client.get("/")
    assert dash.status_code == 200
    m = re.search(r'name="csrf_token"\s+value="([0-9a-f]{64})"', dash.text)
    assert m is not None
    csrf = m.group(1)

    # 5. Missing/bad CSRF token is rejected with 403
    bad_csrf = client.post(
        "/sites/add",
        data={
            "urls_text": "https://fwciga.org/assessments/",
            "emails_text": "user@company.com",
            "csrf_token": "deadbeef",
        },
    )
    assert bad_csrf.status_code == 403

    # 6. SSRF internal URL is blocked even with valid auth + CSRF
    ssrf_resp = client.post(
        "/sites/add",
        data={
            "urls_text": "http://169.254.169.254/latest/meta-data/",
            "emails_text": "user@company.com",
            "csrf_token": csrf,
        },
    )
    assert ssrf_resp.status_code == 303
    assert "err=" in ssrf_resp.headers["location"]
    assert len(db.list_sites()) == 0

    # 7. Site detail renders cleanly with rate hero cards, verbatim wording, and SVG trend sparklines
    from ratewatch.models import (
        AssessmentStatus,
        HistoricalRatePoint,
        RateItem,
        SiteAnalysisResult,
        SiteState,
    )

    site, _ = db.upsert_site("https://erd.dli.mt.gov/rates", emails=["team@corp.com"])
    analysis = SiteAnalysisResult(
        entity_name="Montana DLI",
        jurisdiction="Montana (MT)",
        program_name="Workers' Comp Surcharges",
        assessment_status=AssessmentStatus.ACTIVE,
        rates=[
            RateItem(
                rate_name="Admin Fund",
                rate_value="0.005441",
                numeric_value=0.005441,
                effective_start="2026-07-01",
                verbatim_excerpt="Admin Fund rate is 0.005441.",
                source_url="https://erd.dli.mt.gov/rates",
            )
        ],
        historical_rates=[
            HistoricalRatePoint(
                rate_name="Admin Fund",
                rate_value="0.008925",
                numeric_value=0.008925,
                effective_start="2024-07-01",
            )
        ],
        official_announcement_verbatim="New rates are posted in April to be effective on July 1.",
        verbatim_source_url="https://erd.dli.mt.gov/rates",
        verbatim_verified=True,
        executive_summary="Admin Fund surcharge is 0.005441 effective July 1, 2026.",
    )
    db.save_snapshot(site.id, content_hash="abc", analysis=analysis, pages_visited=1, llm_calls_used=2)
    db.update_site_after_analysis(
        site.id,
        analysis=analysis,
        state=SiteState.DORMANT,
        watch_window_start="2027-04-01",
        watch_window_end="2027-04-30",
        next_check_at="2027-04-01",
        content_hash="abc",
        changed=True,
    )
    detail = client.get(f"/sites/{site.id}")
    assert detail.status_code == 200
    assert "Verbatim Verified" in detail.text
    assert "<svg viewBox=\"0 0 280 74\"" in detail.text
    assert "0.005441" in detail.text
    assert "Send Email Now" in detail.text

    # 8. On-demand Send Email Now (single site + full portfolio) enforces CSRF & writes sanitized email
    bad_email_csrf = client.post(
        f"/sites/{site.id}/send-email",
        data={"recipient_email": "me@corp.com", "csrf_token": "bad"},
    )
    assert bad_email_csrf.status_code == 403

    ok_site_email = client.post(
        f"/sites/{site.id}/send-email",
        data={"recipient_email": "me@corp.com", "csrf_token": csrf},
    )
    assert ok_site_email.status_code == 303
    assert "msg=" in ok_site_email.headers["location"]
    site_previews = list(settings.outbox_dir.glob(f"*brief_site{site.id}*.html"))
    assert len(site_previews) == 1
    brief_html = site_previews[0].read_text(encoding="utf-8")
    assert "0.005441" in brief_html
    assert "New rates are posted in April" in brief_html
    assert "Historical Trend Report" in brief_html

    ok_port_email = client.post(
        "/send-summary-email",
        data={"recipient_email": "me@corp.com", "csrf_token": csrf},
    )
    assert ok_port_email.status_code == 303
    assert "msg=" in ok_port_email.headers["location"]
    port_previews = list(settings.outbox_dir.glob("*portfolio_summary*.html"))
    assert len(port_previews) == 1
    assert "Workers&#x27; Comp Surcharges" in port_previews[0].read_text(encoding="utf-8")
