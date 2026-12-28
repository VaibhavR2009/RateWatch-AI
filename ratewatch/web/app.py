"""Security-hardened localhost FastAPI Web UI with invite-only Supabase Auth, verbatim wording, and trends."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import socket
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import quote_plus

from fastapi import BackgroundTasks, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from ratewatch.agent.llm import GeminiFreeClient
from ratewatch.agent.trends import TrendReportAgent, build_deterministic_trend_report
from ratewatch.auth.supabase_auth import AuthError, SupabaseAuthClient
from ratewatch.config import Settings, get_settings, reset_settings_cache
from ratewatch.notifier.email import EmailNotifier
from ratewatch.scheduler.engine import MonitoringEngine
from ratewatch.security.files import LockBusyError
from ratewatch.security.net import SecurityError, validate_url_security
from ratewatch.security.sanitize import parse_email_list, validate_email_address
from ratewatch.storage.factory import StorageBackend, create_storage

logger = logging.getLogger("ratewatch.web")

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_SESSION_COOKIE = "rw_session"
_SESSION_TTL_SECONDS = 60 * 60 * 12


@dataclass
class _WebSession:
    session_id: str
    email: str
    auth_mode: str  # "supabase" or "local_token"
    access_token: str = ""
    refresh_token: str = ""
    expires_at: float = 0.0
    created_at: float = 0.0


def assert_port_available(host: str, port: int) -> None:
    """Detect if another server (e.g. a stale Windows process) is already listening on host:port.

    On Windows, uvicorn's SO_REUSEADDR allows a second server to bind the same port silently
    while browsers keep hitting the older process. Checking with a quick TCP connect prevents this.
    """
    check_host = "127.0.0.1" if host.lower() in {"localhost", "127.0.0.1"} else host
    try:
        with socket.create_connection((check_host, port), timeout=0.35):
            raise RuntimeError(
                f"Port {port} on {check_host} is ALREADY in use by an older running server. "
                "Stop the previous RateWatch AI process first before starting a new one."
            )
    except OSError:
        return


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


def _build_sparkline_series(rate_history: list) -> list[dict]:
    """Compute pure-numeric coordinates for server-rendered inline SVG trend charts (zero JS)."""
    grouped: dict[str, list[dict]] = defaultdict(list)
    display_names: dict[str, str] = {}

    for rec in rate_history:
        if rec.numeric_value is None:
            continue
        canon = re.sub(r"\s+", " ", re.sub(r"\s*/\s*", " / ", (rec.rate_name or "").strip())).lower()
        display_names.setdefault(canon, rec.rate_name.strip())
        grouped[canon].append(
            {
                "label": (rec.effective_start or rec.captured_at or "")[:10],
                "value": float(rec.numeric_value),
                "display": rec.rate_value,
            }
        )

    charts: list[dict] = []
    width, height, pad_x, pad_y = 280.0, 74.0, 14.0, 12.0
    for canon, pts in grouped.items():
        # De-duplicate by date label and sort chronologically
        by_label: dict[str, dict] = {}
        for p in pts:
            by_label[p["label"]] = p
        ordered = [by_label[k] for k in sorted(by_label.keys())]
        if len(ordered) < 2:
            continue

        vals = [p["value"] for p in ordered]
        vmin, vmax = min(vals), max(vals)
        span = (vmax - vmin) if vmax > vmin else 1.0

        coords: list[dict] = []
        n = len(ordered)
        for i, p in enumerate(ordered):
            x = pad_x + (i / (n - 1)) * (width - 2 * pad_x)
            y = (height - pad_y) - ((p["value"] - vmin) / span) * (height - 2 * pad_y) if vmax > vmin else height / 2.0
            coords.append(
                {
                    "x": round(x, 1),
                    "y": round(y, 1),
                    "label": p["label"],
                    "display": p["display"],
                    "value": p["value"],
                }
            )

        polyline = " ".join(f"{c['x']},{c['y']}" for c in coords)
        area_points = f"{coords[0]['x']},{height - pad_y + 4} {polyline} {coords[-1]['x']},{height - pad_y + 4}"
        delta = vals[-1] - vals[0]
        if abs(delta) < 1e-9:
            trend_color = "#475569"
            trend_badge = "Stable"
        elif delta > 0:
            trend_color = "#b45309"
            trend_badge = "Up"
        else:
            trend_color = "#047857"
            trend_badge = "Down"

        charts.append(
            {
                "name": display_names[canon],
                "coords": coords,
                "polyline": polyline,
                "area_points": area_points,
                "first_label": ordered[0]["label"],
                "last_label": ordered[-1]["label"],
                "first_val": ordered[0]["display"],
                "last_val": ordered[-1]["display"],
                "min_val": f"{vmin:g}",
                "max_val": f"{vmax:g}",
                "color": trend_color,
                "badge": trend_badge,
                "count": len(ordered),
            }
        )
    return charts


def create_app(
    *,
    settings: Settings | None = None,
    db: StorageBackend | None = None,
    auth_client: SupabaseAuthClient | None = None,
) -> FastAPI:
    settings_injected = settings is not None
    cfg = settings or get_settings()
    # Explicit `db` (e.g. SQLite in tests or local mode) is preserved; otherwise created dynamically per request
    injected_db = db
    ui_secret = cfg.get_or_create_ui_token()
    effective_auth = cfg.effective_auth_mode
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

    def _active_settings() -> Settings:
        """Reload .env settings cleanly for SMTP/config changes unless settings were explicitly injected."""
        if settings_injected:
            return cfg
        reset_settings_cache()
        return get_settings()

    supa_auth: SupabaseAuthClient | None = auth_client
    if supa_auth is None and effective_auth == "supabase":
        supa_auth = SupabaseAuthClient(
            supabase_url=cfg.supabase_url,
            publishable_key=cfg.supabase_publishable_key.get_secret_value(),
        )

    # Server-side session table so Supabase JWTs NEVER enter browser cookies
    sessions: dict[str, _WebSession] = {}

    app = FastAPI(
        title="RateWatch AI",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = cfg
    app.state.ui_token = ui_secret
    app.state.auth_mode = effective_auth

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

    def _get_session(request: Request) -> Optional[_WebSession]:
        cookie_val = request.cookies.get(_SESSION_COOKIE, "")
        sid = _verify_signed(ui_secret, cookie_val)
        if not sid:
            return None
        sess = sessions.get(sid)
        if sess is None:
            return None
        now = time.time()
        if now - sess.created_at > _SESSION_TTL_SECONDS:
            sessions.pop(sid, None)
            return None
        # Transparently refresh Supabase Auth JWT before expiry
        if sess.auth_mode == "supabase" and supa_auth is not None and sess.expires_at and now > (sess.expires_at - 120):
            if sess.refresh_token:
                try:
                    refreshed = supa_auth.refresh_session(sess.refresh_token)
                    sess.access_token = refreshed.access_token
                    sess.refresh_token = refreshed.refresh_token
                    sess.expires_at = refreshed.expires_at
                except AuthError:
                    sessions.pop(sid, None)
                    return None
        return sess

    def _require_session(request: Request) -> _WebSession:
        sess = _get_session(request)
        if not sess:
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return sess

    def _require_csrf(request: Request, csrf_token: str) -> _WebSession:
        sess = _require_session(request)
        expected = _csrf_for_session(ui_secret, sess.session_id)
        if not csrf_token or not hmac.compare_digest(csrf_token, expected):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
        return sess

    def _storage_for_session(sess: _WebSession) -> StorageBackend:
        if injected_db is not None:
            return injected_db
        if sess.auth_mode == "supabase" and sess.access_token and cfg.storage_backend != "sqlite":
            return create_storage(cfg, user_access_token=sess.access_token)
        return create_storage(cfg)

    def _storage_label(storage: StorageBackend) -> str:
        return "Supabase PostgreSQL (RLS)" if storage.__class__.__name__ == "SupabaseStore" else "Local SQLite"

    async def _run_sites_background(
        site_ids: list[int] | None,
        force_llm: bool,
        user_access_token: str | None,
    ) -> None:
        if injected_db is not None:
            bg_db: StorageBackend = injected_db
        elif cfg.effective_storage_backend == "supabase":
            bg_db = create_storage(cfg)
        elif user_access_token and cfg.supabase_url and cfg.storage_backend != "sqlite":
            bg_db = create_storage(cfg, user_access_token=user_access_token)
        else:
            bg_db = create_storage(cfg)

        engine = MonitoringEngine(cfg, bg_db)
        try:
            await engine.run_due_sites(site_ids=site_ids, force_llm=force_llm, use_lock=True)
        except LockBusyError:
            logger.info("Background run skipped: another check is already running.")
        except Exception as exc:
            logger.exception("Background check failed: %s", exc)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "auth_mode": effective_auth}

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, err: str = ""):
        if _get_session(request):
            return RedirectResponse(url="/", status_code=303)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error": err,
                "auth_mode": effective_auth,
                "allow_public_signup": cfg.allow_public_signup,
            },
        )

    @app.post("/login")
    async def login_submit(
        token: str = Form(""),
        email: str = Form(""),
        password: str = Form(""),
    ):
        now = time.time()
        if effective_auth == "supabase":
            if supa_auth is None:
                return RedirectResponse(url="/login?err=Supabase+Auth+is+not+configured", status_code=303)
            if not email.strip() or not password:
                return RedirectResponse(url="/login?err=Email+and+password+are+required", status_code=303)
            try:
                auth_sess = supa_auth.sign_in_with_password(email.strip(), password)
            except AuthError as exc:
                return RedirectResponse(url=f"/login?err={quote_plus(str(exc))}", status_code=303)

            sid = secrets.token_urlsafe(32)
            sessions[sid] = _WebSession(
                session_id=sid,
                email=auth_sess.email or email.strip().lower(),
                auth_mode="supabase",
                access_token=auth_sess.access_token,
                refresh_token=auth_sess.refresh_token,
                expires_at=auth_sess.expires_at,
                created_at=now,
            )
            resp = RedirectResponse(url="/", status_code=303)
            resp.set_cookie(
                key=_SESSION_COOKIE,
                value=_sign_value(ui_secret, sid),
                httponly=True,
                samesite="strict",
                max_age=_SESSION_TTL_SECONDS,
            )
            return resp

        # Local token fallback mode
        if not hmac.compare_digest(token.strip(), ui_secret):
            return RedirectResponse(url="/login?err=Invalid+access+token", status_code=303)
        sid = secrets.token_urlsafe(32)
        sessions[sid] = _WebSession(
            session_id=sid,
            email="local-admin",
            auth_mode="local_token",
            created_at=now,
        )
        resp = RedirectResponse(url="/", status_code=303)
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=_sign_value(ui_secret, sid),
            httponly=True,
            samesite="strict",
            max_age=_SESSION_TTL_SECONDS,
        )
        return resp

    @app.post("/logout")
    async def logout(request: Request, csrf_token: str = Form(...)):
        sess = _require_csrf(request, csrf_token)
        if sess.auth_mode == "supabase" and supa_auth is not None and sess.access_token:
            supa_auth.sign_out(sess.access_token)
        sessions.pop(sess.session_id, None)
        resp = RedirectResponse(url="/login", status_code=303)
        resp.delete_cookie(_SESSION_COOKIE)
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request, msg: str = "", err: str = ""):
        sess = _get_session(request)
        if not sess:
            return RedirectResponse(url="/login", status_code=303)

        storage = _storage_for_session(sess)
        try:
            sites = storage.list_sites()
            site_cards = []
            for s in sites:
                snap = storage.get_latest_snapshot(s.id)
                site_cards.append({"site": s, "snapshot": snap})

            usage = storage.get_today_api_usage()
            recent_events = storage.list_change_events(limit=10)
            audit_logs = storage.list_audit_logs(limit=15)
        except Exception as exc:
            logger.error("Dashboard load error: %s", exc)
            site_cards, usage, recent_events, audit_logs = [], {"requests": 0, "input_tokens": 0, "output_tokens": 0}, [], []
            err = f"Backend error (have you applied supabase/migrations/001_ratewatch_schema.sql?): {exc}"

        dormant_count = sum(1 for c in site_cards if c["site"].state.value == "DORMANT")
        watching_count = sum(1 for c in site_cards if c["site"].state.value in {"WATCHING", "EXTENDED_WATCH"})
        periodic_count = sum(1 for c in site_cards if c["site"].state.value == "PERIODIC")
        attention_count = sum(1 for c in site_cards if c["site"].state.value in {"ERROR", "NEW"})
        upcoming_dates = sorted(
            (c["site"].next_check_at, c["site"].jurisdiction or c["site"].display_name or c["site"].url)
            for c in site_cards
            if c["site"].next_check_at and c["site"].state.value != "PAUSED"
        )
        next_upcoming = upcoming_dates[0] if upcoming_dates else None
        quota_pct = min(100, int((usage.get("requests", 0) / max(1, cfg.gemini_max_rpd)) * 100))

        live_cfg = _active_settings()
        return templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context={
                "csrf_token": _csrf_for_session(ui_secret, sess.session_id),
                "user_email": sess.email,
                "storage_label": _storage_label(storage),
                "site_cards": site_cards,
                "dormant_count": dormant_count,
                "watching_count": watching_count,
                "periodic_count": periodic_count,
                "attention_count": attention_count,
                "next_upcoming": next_upcoming,
                "quota_pct": quota_pct,
                "usage": usage,
                "max_rpd": live_cfg.gemini_max_rpd,
                "smtp_enabled": live_cfg.smtp_enabled,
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
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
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
                    resolve_dns=False,
                )
                site, _ = storage.upsert_site(
                    safe_url,
                    emails=emails,
                    display_name=display_name if len(raw_lines) == 1 else "",
                    actor_email=sess.email,
                )
                added_ids.append(site.id)
            except SecurityError as exc:
                errors.append(f"{raw_url}: {exc}")

        if added_ids:
            background_tasks.add_task(_run_sites_background, added_ids, False, sess.access_token or None)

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
        sess = _require_csrf(request, csrf_token)
        background_tasks.add_task(_run_sites_background, None, False, sess.access_token or None)
        return RedirectResponse(
            url="/?msg=Due-site+check+launched+in+the+background.+Refresh+in+a+few+seconds.",
            status_code=303,
        )

    @app.post("/send-summary-email")
    async def send_portfolio_summary_now(
        request: Request,
        recipient_email: str = Form(""),
        csrf_token: str = Form(...),
    ):
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        target = recipient_email.strip() or (sess.email if "@" in sess.email else "")
        try:
            addr = validate_email_address(target)
        except ValueError as exc:
            return RedirectResponse(url=f"/?err={quote_plus(str(exc))}", status_code=303)

        sites = storage.list_sites()
        if not sites:
            return RedirectResponse(url="/?err=No+monitored+sites+available+to+email+yet.", status_code=303)

        items = [{"site": s, "snapshot": storage.get_latest_snapshot(s.id)} for s in sites]
        notifier = EmailNotifier(_active_settings())
        delivery = notifier.send_portfolio_summary_email(items=items, recipients=[addr])
        storage.log_audit(
            "manual_portfolio_email",
            f"On-demand portfolio summary email ({delivery.mode}) for {addr}: {delivery.details}",
            actor_email=sess.email,
        )
        if delivery.sent:
            return RedirectResponse(
                url=f"/?msg={quote_plus(f'Portfolio summary email sent to {addr}.')}",
                status_code=303,
            )
        if delivery.mode == "outbox_preview":
            fname = delivery.outbox_html_path.name if delivery.outbox_html_path else "data/outbox/"
            return RedirectResponse(
                url=f"/?msg={quote_plus(f'Email preview saved to data/outbox/{fname} for {addr} (set SMTP_ENABLED=true in .env to deliver live).')}",
                status_code=303,
            )
        return RedirectResponse(url=f"/?err={quote_plus(delivery.details)}", status_code=303)

    @app.get("/sites/{site_id}", response_class=HTMLResponse)
    async def site_detail(request: Request, site_id: int, msg: str = "", err: str = ""):
        sess = _get_session(request)
        if not sess:
            return RedirectResponse(url="/login", status_code=303)
        storage = _storage_for_session(sess)
        site = storage.get_site(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        snapshots = storage.list_snapshots(site_id, limit=15)
        events = storage.list_change_events(site_id, limit=20)
        rate_history = storage.list_rate_history(site_id, limit=100)
        latest_trend = next((ev.trend_report for ev in events if ev.trend_report is not None), None)
        sparklines = _build_sparkline_series(rate_history)
        return templates.TemplateResponse(
            request=request,
            name="site_detail.html",
            context={
                "csrf_token": _csrf_for_session(ui_secret, sess.session_id),
                "user_email": sess.email,
                "storage_label": _storage_label(storage),
                "site": site,
                "latest": snapshots[0] if snapshots else None,
                "snapshots": snapshots,
                "events": events,
                "rate_history": rate_history,
                "latest_trend": latest_trend,
                "sparklines": sparklines,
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
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        if not storage.get_site(site_id):
            raise HTTPException(status_code=404, detail="Site not found")
        background_tasks.add_task(_run_sites_background, [site_id], True, sess.access_token or None)
        return RedirectResponse(
            url=f"/sites/{site_id}?msg=Full+AI+analysis+started+in+the+background.",
            status_code=303,
        )

    @app.post("/sites/{site_id}/trend")
    async def generate_site_trend(
        request: Request,
        site_id: int,
        csrf_token: str = Form(...),
    ):
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        site = storage.get_site(site_id)
        latest = storage.get_latest_snapshot(site_id)
        if not site or not latest:
            return RedirectResponse(url=f"/sites/{site_id}?err=Run+initial+analysis+first.", status_code=303)
        history = storage.list_rate_history(site_id, limit=200)
        llm = GeminiFreeClient(cfg, storage)
        trend = await TrendReportAgent(llm).generate_trend_report(
            analysis=latest.analysis,
            history=history,
            diff=None,
        )
        storage.save_change_event(
            site_id,
            old_snapshot_id=latest.id,
            new_snapshot_id=latest.id,
            category="trend_report",
            summary=trend.headline,
            changes=[],
            exact_verbatim_wording=latest.analysis.official_announcement_verbatim,
            verbatim_source_url=latest.analysis.verbatim_source_url or site.url,
            trend_report=trend,
        )
        storage.log_audit("trend_report_generated", f"Generated Gemini trend report for site #{site_id}", site_id=site_id, actor_email=sess.email)
        return RedirectResponse(url=f"/sites/{site_id}?msg=Fresh+Gemini+historical+trend+report+generated.", status_code=303)

    @app.post("/sites/{site_id}/send-email")
    async def send_site_email_now(
        request: Request,
        site_id: int,
        recipient_email: str = Form(""),
        csrf_token: str = Form(...),
    ):
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        site = storage.get_site(site_id)
        latest = storage.get_latest_snapshot(site_id)
        if not site or not latest:
            return RedirectResponse(
                url=f"/sites/{site_id}?err=Run+initial+analysis+first+before+sending+an+email.",
                status_code=303,
            )

        target = recipient_email.strip() or (sess.email if "@" in sess.email else "")
        try:
            addr = validate_email_address(target)
        except ValueError as exc:
            return RedirectResponse(url=f"/sites/{site_id}?err={quote_plus(str(exc))}", status_code=303)

        events = storage.list_change_events(site_id, limit=10)
        trend = next((ev.trend_report for ev in events if ev.trend_report is not None), None)
        if trend is None:
            history = storage.list_rate_history(site_id, limit=200)
            if history:
                trend = build_deterministic_trend_report(latest.analysis, history, None)

        notifier = EmailNotifier(_active_settings())
        delivery = notifier.send_current_brief_email(
            site=site,
            analysis=latest.analysis,
            recipients=[addr],
            trend_report=trend,
        )
        storage.log_audit(
            "manual_site_email",
            f"On-demand briefing email ({delivery.mode}) for site #{site_id} to {addr}: {delivery.details}",
            site_id=site_id,
            actor_email=sess.email,
        )
        if delivery.sent:
            return RedirectResponse(
                url=f"/sites/{site_id}?msg={quote_plus(f'Current rate briefing sent to {addr}.')}",
                status_code=303,
            )
        if delivery.mode == "outbox_preview":
            fname = delivery.outbox_html_path.name if delivery.outbox_html_path else "data/outbox/"
            return RedirectResponse(
                url=f"/sites/{site_id}?msg={quote_plus(f'Email preview saved to data/outbox/{fname} for {addr} (set SMTP_ENABLED=true in .env to deliver live).')}",
                status_code=303,
            )
        return RedirectResponse(url=f"/sites/{site_id}?err={quote_plus(delivery.details)}", status_code=303)

    @app.post("/sites/{site_id}/subscribers/add")
    async def site_add_subscriber(
        request: Request,
        site_id: int,
        email: str = Form(...),
        csrf_token: str = Form(...),
    ):
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        try:
            addr = validate_email_address(email)
        except ValueError as exc:
            return RedirectResponse(url=f"/sites/{site_id}?err={quote_plus(str(exc))}", status_code=303)
        storage.add_subscriber(site_id, addr, actor_email=sess.email)
        return RedirectResponse(url=f"/sites/{site_id}?msg=Subscriber+added.", status_code=303)

    @app.post("/sites/{site_id}/subscribers/remove")
    async def site_remove_subscriber(
        request: Request,
        site_id: int,
        email: str = Form(...),
        csrf_token: str = Form(...),
    ):
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        storage.remove_subscriber(site_id, email.strip().lower(), actor_email=sess.email)
        return RedirectResponse(url=f"/sites/{site_id}?msg=Subscriber+removed.", status_code=303)

    @app.post("/sites/{site_id}/toggle-pause")
    async def site_toggle_pause(
        request: Request,
        site_id: int,
        csrf_token: str = Form(...),
    ):
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        site = storage.get_site(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        storage.set_site_paused(site_id, paused=(site.state.value != "PAUSED"), actor_email=sess.email)
        return RedirectResponse(url=f"/sites/{site_id}?msg=Site+status+updated.", status_code=303)

    @app.post("/sites/{site_id}/delete")
    async def site_delete(
        request: Request,
        site_id: int,
        csrf_token: str = Form(...),
    ):
        sess = _require_csrf(request, csrf_token)
        storage = _storage_for_session(sess)
        storage.delete_site(site_id, actor_email=sess.email)
        return RedirectResponse(url="/?msg=Monitored+site+deleted.", status_code=303)

    return app
