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
