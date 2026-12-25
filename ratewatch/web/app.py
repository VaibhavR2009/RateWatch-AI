"""Security-hardened localhost FastAPI Web UI for adding links, emails, and viewing rates."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from pathlib import Path
from typing import Optional
from urllib.parse import quote_plus

from fastapi import BackgroundTasks, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from ratewatch.config import Settings, get_settings
from ratewatch.scheduler.engine import MonitoringEngine
from ratewatch.security.files import LockBusyError
from ratewatch.security.net import SecurityError, validate_url_security
from ratewatch.security.sanitize import parse_email_list, validate_email_address
from ratewatch.storage.db import Database

logger = logging.getLogger("ratewatch.web")

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_SESSION_COOKIE = "rw_session"


def _sign_value(secret_key: str, value: str) -> str:
    mac = hmac.new(secret_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{value}.{mac}"


def _verify_signed(secret_key: str, signed: str) -> Optional[str]:
    if not signed or "." not in signed:
        return None
    value, mac = signed.rsplit(".", 1)
    expected = hmac.new(secret_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()
    if hmac.compare_digest(mac, expected):
        return value
    return None


def _csrf_for_session(secret_key: str, session_id: str) -> str:
    return hmac.new(
        secret_key.encode("utf-8"),
        f"csrf:{session_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_app(
    *,
    settings: Settings | None = None,
    db: Database | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    database = db or Database(cfg.db_path)
    ui_token = cfg.get_or_create_ui_token()
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

    app = FastAPI(
        title="RateWatch AI",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = cfg
    app.state.db = database
    app.state.ui_token = ui_token

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; "
            "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def _current_session_id(request: Request) -> Optional[str]:
        cookie_val = request.cookies.get(_SESSION_COOKIE, "")
        return _verify_signed(ui_token, cookie_val)

    def _require_auth(request: Request) -> str:
        sid = _current_session_id(request)
        if not sid:
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return sid

    def _require_csrf(request: Request, csrf_token: str) -> str:
        sid = _require_auth(request)
        expected = _csrf_for_session(ui_token, sid)
        if not csrf_token or not hmac.compare_digest(csrf_token, expected):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
        return sid

    async def _run_sites_background(site_ids: list[int] | None, force_llm: bool = False) -> None:
        engine = MonitoringEngine(cfg, database)
        try:
            await engine.run_due_sites(site_ids=site_ids, force_llm=force_llm, use_lock=True)
        except LockBusyError:
            logger.info("Background run skipped: another check is already running.")
        except Exception as exc:
            logger.exception("Background check failed: %s", exc)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok"}

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, err: str = ""):
        if _current_session_id(request):
            return RedirectResponse(url="/", status_code=303)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": err},
        )

    @app.post("/login")
    async def login_submit(token: str = Form(...)):
        if not hmac.compare_digest(token.strip(), ui_token):
            return RedirectResponse(url="/login?err=Invalid+access+token", status_code=303)
        sid = secrets.token_urlsafe(24)
        resp = RedirectResponse(url="/", status_code=303)
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=_sign_value(ui_token, sid),
            httponly=True,
            samesite="strict",
            max_age=60 * 60 * 12,
        )
        return resp

    @app.post("/logout")
    async def logout(request: Request, csrf_token: str = Form(...)):
        _require_csrf(request, csrf_token)
        resp = RedirectResponse(url="/login", status_code=303)
        resp.delete_cookie(_SESSION_COOKIE)
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request, msg: str = "", err: str = ""):
        sid = _current_session_id(request)
        if not sid:
            return RedirectResponse(url="/login", status_code=303)

        sites = database.list_sites()
        site_cards = []
        for s in sites:
            snap = database.get_latest_snapshot(s.id)
            site_cards.append({"site": s, "snapshot": snap})

        usage = database.get_today_api_usage()
        recent_events = database.list_change_events(limit=10)
        audit_logs = database.list_audit_logs(limit=15)

        return templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context={
                "csrf_token": _csrf_for_session(ui_token, sid),
                "site_cards": site_cards,
                "usage": usage,
                "max_rpd": cfg.gemini_max_rpd,
                "smtp_enabled": cfg.smtp_enabled,
                "recent_events": recent_events,
                "audit_logs": audit_logs,
                "msg": msg,
                "err": err,
            },
        )

    @app.post("/sites/add")
    async def add_sites(
        request: Request,
        background_tasks: BackgroundTasks,
        urls_text: str = Form(...),
        emails_text: str = Form(""),
        display_name: str = Form(""),
        csrf_token: str = Form(...),
    ):
        _require_csrf(request, csrf_token)
        try:
            emails = parse_email_list(emails_text)
        except ValueError as exc:
            return RedirectResponse(url=f"/?err={quote_plus(str(exc))}", status_code=303)

        raw_lines = [ln.strip() for ln in urls_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not raw_lines:
            return RedirectResponse(url="/?err=Please+enter+at+least+one+HTTPS+URL", status_code=303)

        added_ids: list[int] = []
        errors: list[str] = []
        for raw_url in raw_lines[:200]:
            try:
                safe_url = validate_url_security(
                    raw_url,
                    require_https=cfg.require_https,
                    resolve_dns=False,  # Full DNS SSRF check also runs on every fetch
                )
                site, _ = database.upsert_site(
                    safe_url,
                    emails=emails,
                    display_name=display_name if len(raw_lines) == 1 else "",
                )
                added_ids.append(site.id)
            except SecurityError as exc:
                errors.append(f"{raw_url}: {exc}")

        if added_ids:
            background_tasks.add_task(_run_sites_background, added_ids, False)

        if errors and not added_ids:
            return RedirectResponse(url=f"/?err={quote_plus('; '.join(errors[:3]))}", status_code=303)

        note = f"Added {len(added_ids)} site(s) and initiated automatic AI discovery in the background."
        if errors:
            note += f" Blocked {len(errors)} unsafe URL(s)."
        return RedirectResponse(url=f"/?msg={quote_plus(note)}", status_code=303)

    @app.post("/run-due")
    async def trigger_run_due(
        request: Request,
        background_tasks: BackgroundTasks,
        csrf_token: str = Form(...),
    ):
        _require_csrf(request, csrf_token)
        background_tasks.add_task(_run_sites_background, None, False)
        return RedirectResponse(
            url="/?msg=Due-site+check+launched+in+the+background.+Refresh+in+a+few+seconds.",
            status_code=303,
        )

    @app.get("/sites/{site_id}", response_class=HTMLResponse)
    async def site_detail(request: Request, site_id: int, msg: str = "", err: str = ""):
        sid = _current_session_id(request)
        if not sid:
            return RedirectResponse(url="/login", status_code=303)
        site = database.get_site(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        snapshots = database.list_snapshots(site_id, limit=15)
        events = database.list_change_events(site_id, limit=20)
        return templates.TemplateResponse(
            request=request,
            name="site_detail.html",
            context={
                "csrf_token": _csrf_for_session(ui_token, sid),
                "site": site,
                "latest": snapshots[0] if snapshots else None,
                "snapshots": snapshots,
                "events": events,
                "msg": msg,
                "err": err,
            },
        )

    @app.post("/sites/{site_id}/analyze")
    async def trigger_site_analyze(
        request: Request,
        site_id: int,
        background_tasks: BackgroundTasks,
        csrf_token: str = Form(...),
    ):
        _require_csrf(request, csrf_token)
        if not database.get_site(site_id):
            raise HTTPException(status_code=404, detail="Site not found")
        background_tasks.add_task(_run_sites_background, [site_id], True)
        return RedirectResponse(
            url=f"/sites/{site_id}?msg=Full+AI+analysis+started+in+the+background.",
            status_code=303,
        )

    @app.post("/sites/{site_id}/subscribers/add")
    async def site_add_subscriber(
        request: Request,
        site_id: int,
        email: str = Form(...),
        csrf_token: str = Form(...),
    ):
        _require_csrf(request, csrf_token)
        try:
            addr = validate_email_address(email)
        except ValueError as exc:
            return RedirectResponse(url=f"/sites/{site_id}?err={quote_plus(str(exc))}", status_code=303)
        database.add_subscriber(site_id, addr)
        return RedirectResponse(url=f"/sites/{site_id}?msg=Subscriber+added.", status_code=303)

    @app.post("/sites/{site_id}/subscribers/remove")
    async def site_remove_subscriber(
        request: Request,
        site_id: int,
        email: str = Form(...),
        csrf_token: str = Form(...),
    ):
        _require_csrf(request, csrf_token)
        database.remove_subscriber(site_id, email.strip().lower())
        return RedirectResponse(url=f"/sites/{site_id}?msg=Subscriber+removed.", status_code=303)

    @app.post("/sites/{site_id}/toggle-pause")
    async def site_toggle_pause(
        request: Request,
        site_id: int,
        csrf_token: str = Form(...),
    ):
        _require_csrf(request, csrf_token)
        site = database.get_site(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        database.set_site_paused(site_id, paused=(site.state.value != "PAUSED"))
        return RedirectResponse(url=f"/sites/{site_id}?msg=Site+status+updated.", status_code=303)

    @app.post("/sites/{site_id}/delete")
    async def site_delete(
        request: Request,
        site_id: int,
        csrf_token: str = Form(...),
    ):
        _require_csrf(request, csrf_token)
        database.delete_site(site_id)
        return RedirectResponse(url="/?msg=Monitored+site+deleted.", status_code=303)

    return app
