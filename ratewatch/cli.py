"""Command-line interface for RateWatch AI (Supabase + local SQLite compatible)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from ratewatch.agent.llm import GeminiFreeClient
from ratewatch.agent.trends import TrendReportAgent
from ratewatch.config import get_project_root, get_settings, resolve_env_file
from ratewatch.logging_utils import configure_logging
from ratewatch.notifier.email import EmailNotifier
from ratewatch.scheduler.daemon import run_daemon
from ratewatch.scheduler.engine import MonitoringEngine
from ratewatch.scheduler.installers import install_scheduler
from ratewatch.security.files import LockBusyError, restrict_file_permissions
from ratewatch.security.net import SecurityError, validate_url_security
from ratewatch.security.sanitize import parse_email_list
from ratewatch.storage.factory import create_storage, migrate_sqlite_to_supabase
from ratewatch.storage.supabase_store import SupabaseStore


def _cmd_add(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = create_storage(settings)
    emails = parse_email_list(args.email or "")

    urls: list[str] = []
    if args.url:
        urls.append(args.url)
    if args.file:
        path = Path(args.file)
        if not path.exists() and not path.is_absolute():
            alt = get_project_root() / path
            if alt.exists():
                path = alt
        for line in path.read_text(encoding="utf-8").splitlines():
            clean = line.strip()
            if clean and not clean.startswith("#"):
                urls.append(clean)

    if not urls:
        print("Error: provide a URL or --file with one URL per line.", file=sys.stderr)
        return 2

    added_ids: list[int] = []
    for raw_url in urls:
        try:
            safe_url = validate_url_security(
                raw_url,
                require_https=settings.require_https,
                resolve_dns=not args.skip_dns_check,
            )
        except SecurityError as exc:
            print(f"[BLOCKED] {raw_url} -> {exc}", file=sys.stderr)
            continue
        site, created = db.upsert_site(safe_url, emails=emails, display_name=args.name or "")
        added_ids.append(site.id)
        verb = "Added" if created else "Updated"
        print(f"[OK] {verb} Site #{site.id}: {site.url} (subscribers: {', '.join(site.subscribers) or 'none'})")

    if args.analyze_now and added_ids:
        print(f"\nStarting automatic initial discovery for {len(added_ids)} site(s)...")
        engine = MonitoringEngine(settings, db)
        report = asyncio.run(engine.run_due_sites(site_ids=added_ids, force_llm=False))
        print(json.dumps(report.model_dump(mode="json"), indent=2))
    return 0


def _cmd_run_due(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = create_storage(settings)
    engine = MonitoringEngine(settings, db)
    site_ids = [args.site_id] if args.site_id is not None else None
    try:
        report = asyncio.run(
            engine.run_due_sites(site_ids=site_ids, force_llm=args.force)
        )
    except LockBusyError as exc:
        print(f"[SKIPPED] {exc}")
        return 0

    print(
        f"Run complete | evaluated={report.sites_evaluated} "
        f"dormant_skipped={report.sites_skipped_dormant} "
        f"hash_skipped={report.sites_skipped_unchanged_hash} "
        f"llm_analyzed={report.sites_analyzed_with_llm} "
        f"updates={report.updates_detected} "
        f"emails_sent={report.emails_sent} "
        f"errors={report.errors}"
    )
    if args.json:
        print(json.dumps(report.model_dump(mode="json"), indent=2))
    return 1 if report.errors and report.sites_analyzed_with_llm == 0 else 0


def _cmd_list(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = create_storage(settings)
    sites = db.list_sites()
    if args.json:
        print(json.dumps([s.model_dump(mode="json") for s in sites], indent=2))
        return 0
    if not sites:
        print("No sites monitored yet. Run `python -m ratewatch add <url> --email you@company.com --analyze-now`.")
        return 0
    for s in sites:
        snap = db.get_latest_snapshot(s.id)
        rate_preview = (
            ", ".join(f"{r.rate_name}={r.rate_value}" for r in snap.analysis.rates[:3])
            if snap and snap.analysis.rates
            else s.assessment_status.value
        )
        window = (
            f"{s.watch_window_start}..{s.watch_window_end}"
            if s.watch_window_start
            else f"every {s.periodic_check_days}d"
        )
        print(
            f"#{s.id:<3} [{s.state.value:<14}] {s.display_name or s.url}\n"
            f"     URL:        {s.url}\n"
            f"     Rates:      {rate_preview}\n"
            f"     Next Check: {s.next_check_at or 'TBD'} (Window: {window})\n"
            f"     Emails:     {', '.join(s.subscribers) or '(none)'}"
        )
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = create_storage(settings)
    site = db.get_site(args.site_id)
    if not site:
        print(f"Site #{args.site_id} not found.", file=sys.stderr)
        return 1
    snap = db.get_latest_snapshot(site.id)
    events = db.list_change_events(site.id, limit=10)
    history = db.list_rate_history(site.id, limit=50)
    payload = {
        "site": site.model_dump(mode="json"),
        "latest_snapshot": snap.model_dump(mode="json") if snap else None,
        "rate_history": [h.model_dump(mode="json") for h in history],
        "recent_events": [e.model_dump(mode="json") for e in events],
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_trend(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = create_storage(settings)
    site = db.get_site(args.site_id)
    latest = db.get_latest_snapshot(args.site_id)
    if not site or not latest:
        print(f"Site #{args.site_id} not found or not yet analyzed.", file=sys.stderr)
        return 1
    history = db.list_rate_history(site.id, limit=200)
    llm = GeminiFreeClient(settings, db)
    trend = asyncio.run(
        TrendReportAgent(llm).generate_trend_report(
            analysis=latest.analysis,
            history=history,
            diff=None,
        )
    )
    print(json.dumps(trend.model_dump(mode="json"), indent=2))
    return 0


def _cmd_migrate_to_supabase(args: argparse.Namespace) -> int:
    settings = get_settings()
    stats = migrate_sqlite_to_supabase(settings)
    print(
        f"[OK] Migrated local SQLite -> Supabase: "
        f"sites={stats['sites_migrated']} snapshots={stats['snapshots_migrated']} events={stats['events_migrated']}"
    )
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    import uvicorn
    from ratewatch.web.app import assert_port_available, create_app

    settings = get_settings()
    assert_port_available(settings.web_host, settings.web_port)
    app = create_app()
    print("RateWatch AI Local Dashboard (strictly localhost-only):")
    print(f"  URL:            http://{settings.web_host}:{settings.web_port}")
    print(f"  Auth Mode:      {settings.effective_auth_mode} (invite-only={not settings.allow_public_signup})")
    email_status = (
        f"LIVE SMTP ({settings.smtp_host}:{settings.smtp_port})"
        if settings.smtp_enabled
        else "Preview Mode (SMTP_ENABLED=false)"
    )
    print(f"  Email Delivery: {email_status}")
    if settings.effective_auth_mode == "local_token":
        token = settings.get_or_create_ui_token()
        print(f"  Token:     {token}  (stored in data/.ui_token)")
    else:
        print("  Sign in with your Supabase Auth email & password.")
    uvicorn.run(app, host=settings.web_host, port=settings.web_port, log_level=settings.log_level.lower())
    return 0


def _cmd_daemon(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = create_storage(settings)
    if args.with_ui:
        print(f"Local Dashboard URL: http://{settings.web_host}:{settings.web_port}")
        print(f"Auth Mode:           {settings.effective_auth_mode}")
        email_status = (
            f"LIVE SMTP ({settings.smtp_host}:{settings.smtp_port})"
            if settings.smtp_enabled
            else "Preview Mode (SMTP_ENABLED=false)"
        )
        print(f"Email Delivery:      {email_status}")
        if settings.effective_auth_mode == "local_token":
            print(f"Local Access Token:  {settings.get_or_create_ui_token()}")
    asyncio.run(run_daemon(settings, db, with_web_ui=args.with_ui))
    return 0


def _cmd_install_scheduler(args: argparse.Namespace) -> int:
    settings = get_settings()
    msg = install_scheduler(settings, args.mode, apply=args.apply)
    print(msg)
    return 0


def _cmd_test_email(args: argparse.Namespace) -> int:
    settings = get_settings()
    emails = parse_email_list(args.email)
    notifier = EmailNotifier(settings)
    res = notifier.send_test_email(emails)
    print(f"Mode: {res.mode} | Sent: {res.sent} | Details: {res.details}")
    return 0 if (res.sent or res.mode == "outbox_preview") else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    settings = get_settings()
    print("=== RateWatch AI Security & Readiness Check ===")
    print(f"[OK]   Project Root: {get_project_root()}")
    env_file = resolve_env_file()
    if env_file.exists():
        restrict_file_permissions(env_file)
        print(f"[OK]   .env present at {env_file} (permissions tightened to current user)")
    else:
        print(f"[WARN] .env not found at {env_file} (reading environment variables only)")

    key = settings.gemini_api_key.get_secret_value().strip()
    if key and not key.startswith("REPLACE_WITH"):
        print(f"[OK]   GEMINI_API_KEY configured ({key[:4]}...)")
    else:
        print("[FAIL] GEMINI_API_KEY missing")

    print(f"[OK]   Auth Mode: {settings.effective_auth_mode} (invite_only={not settings.allow_public_signup})")
    print(f"[OK]   Storage Backend: {settings.effective_storage_backend}")
    if settings.supabase_url:
        pub = settings.supabase_publishable_key.get_secret_value().strip()
        sec = settings.supabase_secret_key.get_secret_value().strip()
        print(
            f"[OK]   Supabase URL: {settings.supabase_url} "
            f"(publishable={'set' if pub else 'missing'}, secret={'set' if sec else 'not set'})"
        )

    db = create_storage(settings)
    try:
        sites_count = len(db.list_sites())
        usage = db.get_today_api_usage()
        print(f"[OK]   Active Store ({db.__class__.__name__}): sites={sites_count}")
        print(
            f"[OK]   Free-tier quota today: {usage['requests']}/{settings.gemini_max_rpd} requests "
            f"(in_tokens={usage['input_tokens']}, out_tokens={usage['output_tokens']})"
        )
    except Exception as exc:
        print(f"[WARN] Store query failed: {exc}")

    print(f"[OK]   SSRF Guard: REQUIRE_HTTPS={settings.require_https}, WEB_HOST={settings.web_host}")
    print(
        f"[INFO] Email: SMTP_ENABLED={settings.smtp_enabled} "
        f"(host={settings.smtp_host}:{settings.smtp_port}, security={settings.smtp_security})"
    )

    if args.check_supabase:
        sec = settings.supabase_secret_key.get_secret_value().strip()
        if not settings.supabase_url or not sec:
            print("[WARN] --check-supabase needs SUPABASE_URL and SUPABASE_SECRET_KEY in .env.")
            return 1
        supa = SupabaseStore(supabase_url=settings.supabase_url, api_key=sec)
        ok, msg = supa.health_check()
        print(f"[{'OK' if ok else 'FAIL'}] Supabase live check: {msg}")
        if not ok:
            return 1

    if args.check_api and key and not key.startswith("REPLACE_WITH"):
        llm = GeminiFreeClient(settings, db)
        try:
            models = llm.discover_flash_models()
            print(f"[OK]   Gemini API live connection succeeded! Flash models available ({len(models)}):")
            for m in models[:10]:
                print(f"         - {m}")
        except Exception as exc:
            print(f"[FAIL] Gemini API live check failed: {exc}")
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ratewatch",
        description="RateWatch AI — Free, secure intelligent monitor for regulatory assessment rates",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add", help="Add one or more regulatory URLs and subscriber email(s)")
    p_add.add_argument("url", nargs="?", help="Official HTTPS URL to monitor")
    p_add.add_argument("--email", "-e", default="", help="Recipient email(s), comma-separated")
    p_add.add_argument("--name", default="", help="Optional friendly display name")
    p_add.add_argument("--file", "-f", help="Path to text file with one URL per line (bulk import)")
    p_add.add_argument("--analyze-now", action="store_true", help="Immediately run initial agent analysis")
    p_add.add_argument("--skip-dns-check", action="store_true", help="Skip DNS lookup at add-time (still checked on fetch)")
    p_add.set_defaults(func=_cmd_add)

    p_run = sub.add_parser("run-due", help="Run checks ONLY for due sites (NEW / WATCHING / due PERIODIC)")
    p_run.add_argument("--site-id", type=int, default=None, help="Optionally target a single site ID")
    p_run.add_argument("--force", action="store_true", help="Bypass content-hash skip and force full LLM analysis")
    p_run.add_argument("--json", action="store_true", help="Output detailed JSON report")
    p_run.set_defaults(func=_cmd_run_due)

    p_list = sub.add_parser("list", help="List all monitored sites, current rates, and schedules")
    p_list.add_argument("--json", action="store_true")
    p_list.set_defaults(func=_cmd_list)

    p_show = sub.add_parser("show", help="Show full extracted rates, verbatim wording, history, and events for a site")
    p_show.add_argument("site_id", type=int)
    p_show.set_defaults(func=_cmd_show)

    p_trend = sub.add_parser("trend", help="Generate a Gemini historical trend report from stored past rates")
    p_trend.add_argument("site_id", type=int)
    p_trend.set_defaults(func=_cmd_trend)

    p_mig = sub.add_parser("migrate-to-supabase", help="Copy existing local SQLite sites, snapshots, and history into Supabase")
    p_mig.set_defaults(func=_cmd_migrate_to_supabase)

    p_ui = sub.add_parser("ui", help="Start the local secure Web Dashboard (127.0.0.1 only)")
    p_ui.set_defaults(func=_cmd_ui)

    p_daemon = sub.add_parser("daemon", help="Start zero-privilege automatic background scheduler")
    p_daemon.add_argument("--with-ui", action="store_true", help="Also serve the local Web Dashboard")
    p_daemon.set_defaults(func=_cmd_daemon)

    p_sched = sub.add_parser("install-scheduler", help="Generate or install OS scheduler for office VMs")
    p_sched.add_argument("--mode", choices=["systemd-user", "windows-task", "cron"], required=True)
    p_sched.add_argument("--apply", action="store_true", help="Apply immediately on the current OS")
    p_sched.set_defaults(func=_cmd_install_scheduler)

    p_mail = sub.add_parser("test-email", help="Send a test email (or generate local outbox preview)")
    p_mail.add_argument("--email", "-e", required=True, help="Recipient email(s)")
    p_mail.set_defaults(func=_cmd_test_email)

    p_doc = sub.add_parser("doctor", help="Verify security configuration, storage, Supabase, and Gemini API")
    p_doc.add_argument("--check-api", action="store_true", help="Test live Gemini API key and list free Flash models")
    p_doc.add_argument("--check-supabase", action="store_true", help="Test live Supabase HTTPS connection and schema")
    p_doc.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    configure_logging(
        settings.logs_dir,
        level=settings.log_level,
        secrets_to_redact=settings.active_secrets(),
    )
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
