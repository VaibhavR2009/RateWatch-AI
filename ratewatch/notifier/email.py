"""Free, XSS-safe SMTP email notifier with local outbox preview fallback."""

from __future__ import annotations

import logging
import smtplib
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr
from pathlib import Path

from ratewatch.config import Settings
from ratewatch.models import (
    ChangeVerificationResult,
    MonitoredSite,
    SiteAnalysisResult,
    TrendReport,
)
from ratewatch.security.files import restrict_file_permissions
from ratewatch.security.sanitize import (
    escape_html,
    sanitize_header_value,
    validate_email_address,
)

logger = logging.getLogger("ratewatch.notifier.email")


@dataclass
class EmailDeliveryResult:
    sent: bool
    mode: str  # "smtp" or "outbox_preview" or "error"
    details: str
    outbox_html_path: Path | None = None


def _render_rates_html_table(analysis: SiteAnalysisResult) -> str:
    if not analysis.rates:
        return "<p><em>No active numeric rates listed (see status &amp; summary above).</em></p>"
    rows = []
    for r in analysis.rates:
        eff = f"{r.effective_start or 'N/A'}" + (f" to {r.effective_end}" if r.effective_end else "")
        src_html = (
            f'<a href="{escape_html(r.source_url)}">Source</a>'
            if r.source_url.startswith(("https://", "http://"))
            else ""
        )
        rows.append(
            "<tr>"
            f"<td style='padding:8px;border:1px solid #d1d5db;'><strong>{escape_html(r.rate_name)}</strong></td>"
            f"<td style='padding:8px;border:1px solid #d1d5db;font-weight:bold;color:#0f4c81;'>{escape_html(r.rate_value)}</td>"
            f"<td style='padding:8px;border:1px solid #d1d5db;'>{escape_html(eff)}</td>"
            f"<td style='padding:8px;border:1px solid #d1d5db;'>{escape_html(r.applies_to or '-')}</td>"
            f"<td style='padding:8px;border:1px solid #d1d5db;'>{escape_html(r.notes or '-')} {src_html}</td>"
            "</tr>"
        )
    return (
        "<table style='border-collapse:collapse;width:100%;font-size:13px;margin:12px 0;'>"
        "<thead><tr style='background:#f3f4f6;text-align:left;'>"
        "<th style='padding:8px;border:1px solid #d1d5db;'>Rate / Surcharge</th>"
        "<th style='padding:8px;border:1px solid #d1d5db;'>Value</th>"
        "<th style='padding:8px;border:1px solid #d1d5db;'>Effective Period</th>"
        "<th style='padding:8px;border:1px solid #d1d5db;'>Applies To</th>"
        "<th style='padding:8px;border:1px solid #d1d5db;'>Notes &amp; Source</th>"
        "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def _render_rates_plain(analysis: SiteAnalysisResult) -> str:
    if not analysis.rates:
        return "  (No active numeric rates listed; see status above.)"
    lines = []
    for r in analysis.rates:
        eff = f"{r.effective_start or 'N/A'}" + (f" to {r.effective_end}" if r.effective_end else "")
        lines.append(
            f"  - {r.rate_name}: {r.rate_value} | Effective: {eff}"
            + (f" | Applies to: {r.applies_to}" if r.applies_to else "")
            + (f" | Source: {r.source_url}" if r.source_url else "")
        )
        if r.verbatim_excerpt:
            lines.append(f"      Exact excerpt: \"{r.verbatim_excerpt}\"")
    return "\n".join(lines)


def _render_verbatim_html(analysis: SiteAnalysisResult) -> str:
    verbatim = (analysis.official_announcement_verbatim or "").strip()
    if not verbatim:
        excerpts = [f"{r.rate_name}: {r.verbatim_excerpt}" for r in analysis.rates if r.verbatim_excerpt]
        verbatim = "\n".join(excerpts)
    if not verbatim:
        return ""
    src = analysis.verbatim_source_url or (analysis.tracked_urls[0] if analysis.tracked_urls else "")
    verified_badge = (
        "<span style='display:inline-block;background:#dcfce7;color:#166534;font-size:11px;font-weight:700;"
        "padding:2px 8px;border-radius:999px;margin-left:8px;'>VERBATIM VERIFIED</span>"
        if analysis.verbatim_verified
        else ""
    )
    src_line = (
        f"<div style='margin-top:8px;font-size:12px;color:#4b5563;'>Source: "
        f"<a href='{escape_html(src)}'>{escape_html(src)}</a></div>"
        if src.startswith(("https://", "http://"))
        else ""
    )
    return (
        "<h3 style='margin-top:20px;'>Exact Official Wording (Unmodified Agency Text)"
        f"{verified_badge}</h3>"
        "<blockquote style='margin:8px 0 14px;padding:12px 16px;background:#f8fafc;"
        "border-left:4px solid #334155;border-radius:4px;font-family:Georgia,serif;"
        "font-size:13px;color:#1e293b;white-space:pre-wrap;'>"
        f"{escape_html(verbatim)}"
        "</blockquote>"
        f"{src_line}"
    )


def _render_verbatim_plain(analysis: SiteAnalysisResult) -> str:
    verbatim = (analysis.official_announcement_verbatim or "").strip()
    if not verbatim:
        excerpts = [f"{r.rate_name}: {r.verbatim_excerpt}" for r in analysis.rates if r.verbatim_excerpt]
        verbatim = "\n".join(excerpts)
    if not verbatim:
        return ""
    tag = " [VERBATIM VERIFIED]" if analysis.verbatim_verified else ""
    src = analysis.verbatim_source_url or ""
    return (
        f"\nEXACT OFFICIAL WORDING{tag}:\n"
        "------------------------------------------------------------\n"
        f"{verbatim}\n"
        "------------------------------------------------------------\n"
        + (f"Verbatim Source: {src}\n" if src else "")
    )


def _render_trend_html(trend: TrendReport | None) -> str:
    if trend is None:
        return ""
    metric_rows = []
    for m in trend.key_metrics:
        metric_rows.append(
            "<tr>"
            f"<td style='padding:7px;border:1px solid #d1d5db;'><strong>{escape_html(m.rate_name)}</strong></td>"
            f"<td style='padding:7px;border:1px solid #d1d5db;'>{escape_html(m.previous_value)}</td>"
            f"<td style='padding:7px;border:1px solid #d1d5db;font-weight:bold;color:#0f4c81;'>{escape_html(m.current_value)}</td>"
            f"<td style='padding:7px;border:1px solid #d1d5db;'>{escape_html(m.delta_description)}</td>"
            f"<td style='padding:7px;border:1px solid #d1d5db;'>{escape_html(m.historical_min)} &ndash; {escape_html(m.historical_max)} ({m.data_points_analyzed} pts)</td>"
            "</tr>"
        )
    metrics_table = (
        "<table style='border-collapse:collapse;width:100%;font-size:12px;margin:10px 0;'>"
        "<thead><tr style='background:#eef2ff;text-align:left;'>"
        "<th style='padding:7px;border:1px solid #d1d5db;'>Rate Series</th>"
        "<th style='padding:7px;border:1px solid #d1d5db;'>Prior</th>"
        "<th style='padding:7px;border:1px solid #d1d5db;'>Current</th>"
        "<th style='padding:7px;border:1px solid #d1d5db;'>Change / Delta</th>"
        "<th style='padding:7px;border:1px solid #d1d5db;'>Historical Range</th>"
        "</tr></thead><tbody>"
        + "".join(metric_rows)
        + "</tbody></table>"
    ) if metric_rows else ""

    obs_html = (
        "<ul style='margin:8px 0;padding-left:20px;font-size:13px;'>"
        + "".join(f"<li>{escape_html(o)}</li>" for o in trend.historical_observations)
        + "</ul>"
    ) if trend.historical_observations else ""

    outlook_html = (
        f"<p style='font-size:13px;color:#374151;margin-top:8px;'><strong>Outlook:</strong> {escape_html(trend.outlook_note)}</p>"
        if trend.outlook_note
        else ""
    )

    return (
        "<div style='background:#f5f3ff;border:1px solid #ddd6fe;border-left:4px solid #4f46e5;"
        "border-radius:6px;padding:14px 16px;margin:18px 0;'>"
        "<h3 style='margin:0 0 6px;color:#312e81;'>Historical Trend Report (Gemini &bull; Supabase History)</h3>"
        f"<p style='margin:0 0 8px;font-weight:700;color:#1e1b4b;'>{escape_html(trend.headline)} "
        f"<span style='display:inline-block;background:#e0e7ff;color:#3730a3;font-size:11px;padding:2px 8px;"
        f"border-radius:999px;margin-left:6px;text-transform:uppercase;'>{escape_html(trend.direction.replace('_', ' '))}</span></p>"
        f"<p style='margin:0 0 10px;font-size:13px;color:#1f2937;'>{escape_html(trend.executive_brief)}</p>"
        f"{metrics_table}{obs_html}{outlook_html}"
        "</div>"
    )


def _render_trend_plain(trend: TrendReport | None) -> str:
    if trend is None:
        return ""
    lines = [
        "\nHISTORICAL TREND REPORT (Gemini + Supabase History):",
        f"  Headline:  {trend.headline} [{trend.direction.upper()}]",
        f"  Brief:     {trend.executive_brief}",
    ]
    for m in trend.key_metrics:
        lines.append(
            f"  - {m.rate_name}: {m.previous_value} -> {m.current_value} | {m.delta_description} "
            f"(Min–Max: {m.historical_min}–{m.historical_max}, {m.data_points_analyzed} pts)"
        )
    for obs in trend.historical_observations:
        lines.append(f"  * {obs}")
    if trend.outlook_note:
        lines.append(f"  Outlook:   {trend.outlook_note}")
    return "\n".join(lines) + "\n"


class EmailNotifier:
    """Sends sanitized HTML + plain-text alerts via free SMTP or writes local outbox previews."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def _build_message(
        self,
        *,
        recipients: list[str],
        subject: str,
        plain_body: str,
        html_body: str,
    ) -> tuple[EmailMessage, list[str]]:
        valid_recipients = [validate_email_address(r) for r in recipients if r.strip()]
        if not valid_recipients:
            raise ValueError("No valid email recipients provided.")

        from_email = self.settings.smtp_from_email.strip() or self.settings.smtp_username.strip() or "ratewatch@localhost.localdomain"
        if "@" in from_email and not from_email.endswith(".localdomain"):
            from_email = validate_email_address(from_email)
        from_name = sanitize_header_value(self.settings.smtp_from_name, max_len=100)
        safe_subject = sanitize_header_value(subject, max_len=180)

        msg = EmailMessage()
        msg["Subject"] = safe_subject
        msg["From"] = formataddr((from_name, from_email))
        msg["To"] = ", ".join(valid_recipients)
        msg["X-Auto-Response-Suppress"] = "All"
        msg.set_content(plain_body, subtype="plain", charset="utf-8")
        msg.add_alternative(html_body, subtype="html", charset="utf-8")
        return msg, valid_recipients

    def _save_outbox_preview(
        self,
        *,
        prefix: str,
        subject: str,
        recipients: list[str],
        plain_body: str,
        html_body: str,
    ) -> Path:
        self.settings.outbox_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base_name = f"{stamp}_{prefix}"
        html_path = self.settings.outbox_dir / f"{base_name}.html"
        txt_path = self.settings.outbox_dir / f"{base_name}.txt"

        header_banner = (
            f"<!-- Outbox Preview | To: {escape_html(', '.join(recipients))} | "
            f"Subject: {escape_html(subject)} -->\n"
        )
        html_path.write_text(header_banner + html_body, encoding="utf-8")
        txt_path.write_text(
            f"To: {', '.join(recipients)}\nSubject: {subject}\n\n{plain_body}",
            encoding="utf-8",
        )
        restrict_file_permissions(html_path)
        restrict_file_permissions(txt_path)
        return html_path

    def _dispatch(
        self,
        *,
        prefix: str,
        recipients: list[str],
        subject: str,
        plain_body: str,
        html_body: str,
    ) -> EmailDeliveryResult:
        try:
            msg, valid_recipients = self._build_message(
                recipients=recipients,
                subject=subject,
                plain_body=plain_body,
                html_body=html_body,
            )
        except Exception as exc:
            logger.error("Failed building email message: %s", exc)
            return EmailDeliveryResult(sent=False, mode="error", details=f"Invalid email config: {exc}")

        # Always keep a local audit copy in data/outbox/
        preview_path = self._save_outbox_preview(
            prefix=prefix,
            subject=subject,
            recipients=valid_recipients,
            plain_body=plain_body,
            html_body=html_body,
        )

        if not self.settings.smtp_enabled:
            logger.info(
                "SMTP_ENABLED=false; saved email preview for %s to %s",
                ", ".join(valid_recipients),
                preview_path,
            )
            return EmailDeliveryResult(
                sent=False,
                mode="outbox_preview",
                details=f"SMTP disabled; preview saved to {preview_path}",
                outbox_html_path=preview_path,
            )

        host = self.settings.smtp_host.strip()
        port = self.settings.smtp_port
        username = self.settings.smtp_username.strip()
        password = self.settings.smtp_password.get_secret_value()
        # Google displays 16-char Gmail App Passwords in 4 space-separated groups ("xxxx xxxx xxxx xxxx")
        if host.lower().endswith("gmail.com") and password:
            password = "".join(password.split())
        mode = self.settings.smtp_security

        # Enforce TLS 1.2+ with standard CA verification
        tls_ctx = ssl.create_default_context()
        tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        try:
            if mode == "ssl":
                with smtplib.SMTP_SSL(host, port, timeout=20, context=tls_ctx) as server:
                    if username:
                        server.login(username, password)
                    server.send_message(msg, to_addrs=valid_recipients)
            elif mode == "starttls":
                with smtplib.SMTP(host, port, timeout=20) as server:
                    server.ehlo()
                    server.starttls(context=tls_ctx)
                    server.ehlo()
                    if username:
                        server.login(username, password)
                    server.send_message(msg, to_addrs=valid_recipients)
            elif mode == "internal_relay":
                with smtplib.SMTP(host, port, timeout=20) as server:
                    server.ehlo()
                    if server.has_extn("starttls"):
                        server.starttls(context=tls_ctx)
                        server.ehlo()
                    if username:
                        server.login(username, password)
                    server.send_message(msg, to_addrs=valid_recipients)
            else:
                raise ValueError(f"Unsupported SMTP security mode: {mode}")

            logger.info("Sent email %r to %s via %s:%d", subject, ", ".join(valid_recipients), host, port)
            return EmailDeliveryResult(
                sent=True,
                mode="smtp",
                details=f"Sent via {host}:{port} ({mode}) to {', '.join(valid_recipients)}",
                outbox_html_path=preview_path,
            )
        except Exception as exc:
            logger.error("SMTP delivery failed via %s:%d: %s", host, port, exc)
            return EmailDeliveryResult(
                sent=False,
                mode="error",
                details=f"SMTP error ({exc}); preview saved to {preview_path}",
                outbox_html_path=preview_path,
            )

    def send_initial_baseline_email(
        self,
        *,
        site: MonitoredSite,
        analysis: SiteAnalysisResult,
        recipients: list[str],
    ) -> EmailDeliveryResult:
        """Send a confirmation email summarizing initial discovered rates and next watch schedule."""
        label = site.display_name or analysis.program_name or site.url
        subject = f"[RateWatch AI] Baseline Captured: {label}"

        schedule_line = (
            f"Dormant until {site.watch_window_start} (daily watch {site.watch_window_start} to {site.watch_window_end})"
            if site.watch_window_start
            else f"Periodic check every {site.periodic_check_days} days (next check: {site.next_check_at or 'TBD'})"
        )

        plain_body = (
            f"RateWatch AI has completed initial analysis for:\n"
            f"  Program: {analysis.program_name}\n"
            f"  Entity:  {analysis.entity_name} ({analysis.jurisdiction})\n"
            f"  URL:     {site.url}\n"
            f"  Status:  {analysis.assessment_status.value}\n\n"
            f"EXECUTIVE BRIEF:\n{analysis.executive_summary}\n\n"
            f"CURRENT EXTRACTED RATES:\n{_render_rates_plain(analysis)}\n"
            f"{_render_verbatim_plain(analysis)}\n"
            f"AUTOMATED MONITORING SCHEDULE:\n"
            f"  State:     {site.state.value}\n"
            f"  Schedule:  {schedule_line}\n"
            f"  Reasoning: {site.schedule_reasoning}\n\n"
            "No action needed — RateWatch AI will automatically check again when the posting window arrives "
            "and alert you immediately if rates change."
        )

        html_body = (
            "<!doctype html><html><body style='font-family:Segoe UI,Arial,sans-serif;color:#111827;line-height:1.5;max-width:760px;margin:auto;padding:20px;'>"
            "<div style='border-left:4px solid #0f4c81;padding-left:14px;margin-bottom:18px;'>"
            f"<h2 style='margin:0;color:#0f4c81;'>Baseline Captured: {escape_html(label)}</h2>"
            f"<p style='margin:4px 0 0;color:#4b5563;'>{escape_html(analysis.entity_name)} &bull; {escape_html(analysis.jurisdiction)}</p>"
            "</div>"
            f"<p><strong>Official URL:</strong> <a href='{escape_html(site.url)}'>{escape_html(site.url)}</a><br>"
            f"<strong>Assessment Status:</strong> {escape_html(analysis.assessment_status.value)}</p>"
            "<h3>Executive Brief</h3>"
            f"<p style='background:#f9fafb;padding:12px;border-radius:6px;border:1px solid #e5e7eb;'>{escape_html(analysis.executive_summary)}</p>"
            "<h3>Current Rates Found</h3>"
            f"{_render_rates_html_table(analysis)}"
            f"{_render_verbatim_html(analysis)}"
            "<h3>Automated Next-Check Schedule</h3>"
            f"<p><strong>State:</strong> {escape_html(site.state.value)}<br>"
            f"<strong>Schedule:</strong> {escape_html(schedule_line)}<br>"
            f"<strong>Evidence:</strong> {escape_html(site.schedule_reasoning or 'Inferred from official page.')}</p>"
            "<hr style='border:none;border-top:1px solid #e5e7eb;margin:20px 0;'>"
            "<p style='font-size:12px;color:#6b7280;'>Sent automatically by RateWatch AI. All scraped content is sanitized; verify official filings directly via the official links above.</p>"
            "</body></html>"
        )
        return self._dispatch(
            prefix=f"baseline_site{site.id}",
            recipients=recipients,
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
        )

    def send_rate_update_email(
        self,
        *,
        site: MonitoredSite,
        old_analysis: SiteAnalysisResult,
        new_analysis: SiteAnalysisResult,
        diff: ChangeVerificationResult,
        recipients: list[str],
        trend_report: TrendReport | None = None,
    ) -> EmailDeliveryResult:
        """Send an alert with: (1) Executive Brief + Diff, (2) Exact Official Wording, (3) Historical Trend Report."""
        label = site.display_name or new_analysis.program_name or site.url
        subject = f"[RateWatch AI] RATE UPDATE DETECTED: {label}"

        change_lines_plain = []
        change_rows_html = []
        for c in diff.changes:
            change_lines_plain.append(
                f"  * [{c.change_type.upper()}] {c.rate_name}: {c.old_value or 'N/A'} -> {c.new_value or 'N/A'}"
                + (f" (Effective: {c.new_effective})" if c.new_effective else "")
            )
            change_rows_html.append(
                "<tr>"
                f"<td style='padding:8px;border:1px solid #d1d5db;'>{escape_html(c.change_type.replace('_', ' ').title())}</td>"
                f"<td style='padding:8px;border:1px solid #d1d5db;'><strong>{escape_html(c.rate_name)}</strong></td>"
                f"<td style='padding:8px;border:1px solid #d1d5db;color:#991b1b;'>{escape_html(c.old_value or '-')}</td>"
                f"<td style='padding:8px;border:1px solid #d1d5db;color:#065f46;font-weight:bold;'>{escape_html(c.new_value or '-')}</td>"
                f"<td style='padding:8px;border:1px solid #d1d5db;'>{escape_html(c.new_effective or c.details or '-')}</td>"
                "</tr>"
            )

        changes_table_html = (
            "<table style='border-collapse:collapse;width:100%;font-size:13px;margin:12px 0;'>"
            "<thead><tr style='background:#fef3c7;text-align:left;'>"
            "<th style='padding:8px;border:1px solid #d1d5db;'>Change</th>"
            "<th style='padding:8px;border:1px solid #d1d5db;'>Rate Name</th>"
            "<th style='padding:8px;border:1px solid #d1d5db;'>Previous</th>"
            "<th style='padding:8px;border:1px solid #d1d5db;'>New</th>"
            "<th style='padding:8px;border:1px solid #d1d5db;'>Effective / Details</th>"
            "</tr></thead><tbody>"
            + "".join(change_rows_html)
            + "</tbody></table>"
        ) if change_rows_html else ""

        next_schedule_text = (
            f"Daily checks have now STOPPED. Site is {site.state.value} until {site.next_check_at} "
            f"(next watch window: {site.watch_window_start} to {site.watch_window_end})."
            if site.watch_window_start
            else f"Site transitioned to {site.state.value}; next check scheduled for {site.next_check_at}."
        )

        plain_body = (
            f"RATE UPDATE DETECTED for {label}\n"
            f"Entity: {new_analysis.entity_name} ({new_analysis.jurisdiction})\n"
            f"URL:    {site.url}\n\n"
            f"1. EXECUTIVE BRIEF:\n{diff.summary}\n"
            + (f"   {new_analysis.executive_summary}\n" if new_analysis.executive_summary else "")
            + "\nBEFORE vs. AFTER CHANGES:\n"
            + ("\n".join(change_lines_plain) or "  (See updated rates below)")
            + f"\n\nUPDATED CURRENT RATES:\n{_render_rates_plain(new_analysis)}\n"
            + f"{_render_verbatim_plain(new_analysis)}"
            + f"{_render_trend_plain(trend_report)}\n"
            f"NEXT MONITORING WINDOW:\n{next_schedule_text}\n"
            f"Schedule Basis: {site.schedule_reasoning}\n"
        )

        html_body = (
            "<!doctype html><html><body style='font-family:Segoe UI,Arial,sans-serif;color:#111827;line-height:1.5;max-width:780px;margin:auto;padding:20px;'>"
            "<div style='border-left:4px solid #b45309;background:#fffbeb;padding:12px 16px;border-radius:4px;margin-bottom:18px;'>"
            f"<h2 style='margin:0;color:#92400e;'>Rate Update Detected: {escape_html(label)}</h2>"
            f"<p style='margin:4px 0 0;color:#78350f;'>{escape_html(new_analysis.entity_name)} &bull; {escape_html(new_analysis.jurisdiction)}</p>"
            "</div>"
            f"<p><strong>Official URL:</strong> <a href='{escape_html(site.url)}'>{escape_html(site.url)}</a></p>"
            "<h3>Executive Brief</h3>"
            f"<p style='background:#f9fafb;padding:12px;border-radius:6px;border:1px solid #e5e7eb;'>"
            f"<strong>What Changed:</strong> {escape_html(diff.summary)}"
            + (f"<br><span style='color:#4b5563;'>{escape_html(new_analysis.executive_summary)}</span>" if new_analysis.executive_summary else "")
            + "</p>"
            "<h3>Before vs. After Comparison</h3>"
            f"{changes_table_html}"
            "<h3>Full Current Rates</h3>"
            f"{_render_rates_html_table(new_analysis)}"
            f"{_render_verbatim_html(new_analysis)}"
            f"{_render_trend_html(trend_report)}"
            "<h3>Monitoring Status Updated</h3>"
            f"<p style='background:#ecfdf5;border:1px solid #a7f3d0;padding:10px 14px;border-radius:6px;color:#065f46;'>"
            f"{escape_html(next_schedule_text)}</p>"
            f"<p style='font-size:13px;color:#4b5563;'><strong>Schedule Reasoning:</strong> {escape_html(site.schedule_reasoning)}</p>"
            "<hr style='border:none;border-top:1px solid #e5e7eb;margin:20px 0;'>"
            "<p style='font-size:12px;color:#6b7280;'>Sent automatically by RateWatch AI. Historical trend analysis is powered by past rate records stored in Supabase; verify official rate orders via the agency URLs above.</p>"
            "</body></html>"
        )
        return self._dispatch(
            prefix=f"update_site{site.id}",
            recipients=recipients,
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
        )

    def send_current_brief_email(
        self,
        *,
        site: MonitoredSite,
        analysis: SiteAnalysisResult,
        recipients: list[str],
        trend_report: TrendReport | None = None,
    ) -> EmailDeliveryResult:
        """Send an on-demand current snapshot briefing (Brief + Current Rates + Exact Official Wording + Trend Report)."""
        label = site.display_name or analysis.program_name or site.url
        subject = f"[RateWatch AI] Current Rate Briefing: {label}"

        schedule_line = (
            f"Dormant until {site.watch_window_start} (daily watch {site.watch_window_start} to {site.watch_window_end})"
            if site.watch_window_start
            else f"Periodic check every {site.periodic_check_days} days (next check: {site.next_check_at or 'TBD'})"
        )

        plain_body = (
            f"CURRENT RATE BRIEFING for {label}\n"
            f"Entity: {analysis.entity_name} ({analysis.jurisdiction})\n"
            f"URL:    {site.url}\n"
            f"Status: {analysis.assessment_status.value} | Monitor State: {site.state.value}\n\n"
            f"EXECUTIVE BRIEF:\n{analysis.executive_summary}\n\n"
            f"CURRENT EXTRACTED RATES:\n{_render_rates_plain(analysis)}\n"
            f"{_render_verbatim_plain(analysis)}"
            f"{_render_trend_plain(trend_report)}\n"
            f"MONITORING SCHEDULE:\n"
            f"  Next Check: {site.next_check_at or 'TBD'}\n"
            f"  Schedule:   {schedule_line}\n"
            f"  Evidence:   {site.schedule_reasoning}\n"
        )

        html_body = (
            "<!doctype html><html><body style='font-family:Segoe UI,Arial,sans-serif;color:#111827;line-height:1.5;max-width:780px;margin:auto;padding:20px;'>"
            "<div style='border-left:4px solid #1d4ed8;background:#eff6ff;padding:12px 16px;border-radius:4px;margin-bottom:18px;'>"
            f"<h2 style='margin:0;color:#1e3a8a;'>Current Rate Briefing: {escape_html(label)}</h2>"
            f"<p style='margin:4px 0 0;color:#1e40af;'>{escape_html(analysis.entity_name)} &bull; {escape_html(analysis.jurisdiction)}</p>"
            "</div>"
            f"<p><strong>Official URL:</strong> <a href='{escape_html(site.url)}'>{escape_html(site.url)}</a><br>"
            f"<strong>Assessment Status:</strong> {escape_html(analysis.assessment_status.value)} &bull; "
            f"<strong>Monitor State:</strong> {escape_html(site.state.value)}</p>"
            "<h3>Executive Brief</h3>"
            f"<p style='background:#f9fafb;padding:12px;border-radius:6px;border:1px solid #e5e7eb;'>{escape_html(analysis.executive_summary)}</p>"
            "<h3>Current Rates</h3>"
            f"{_render_rates_html_table(analysis)}"
            f"{_render_verbatim_html(analysis)}"
            f"{_render_trend_html(trend_report)}"
            "<h3>Automated Monitoring Schedule</h3>"
            f"<p><strong>Next Check:</strong> {escape_html(site.next_check_at or 'TBD')}<br>"
            f"<strong>Schedule:</strong> {escape_html(schedule_line)}<br>"
            f"<strong>Evidence:</strong> {escape_html(site.schedule_reasoning or '-')}</p>"
            "<hr style='border:none;border-top:1px solid #e5e7eb;margin:20px 0;'>"
            "<p style='font-size:12px;color:#6b7280;'>On-demand briefing generated by RateWatch AI. Verify official filings directly via the agency links above.</p>"
            "</body></html>"
        )
        return self._dispatch(
            prefix=f"brief_site{site.id}",
            recipients=recipients,
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
        )

    def send_portfolio_summary_email(
        self,
        *,
        items: list[dict],
        recipients: list[str],
    ) -> EmailDeliveryResult:
        """Send an on-demand digest summarizing ALL monitored regulatory websites."""
        subject = f"[RateWatch AI] Portfolio Summary ({len(items)} Monitored Sites)"

        plain_sections: list[str] = []
        html_sections: list[str] = []
        for entry in items:
            site: MonitoredSite = entry["site"]
            snap = entry.get("snapshot")
            label = site.display_name or site.program_name or site.url
            window = (
                f"{site.watch_window_start} to {site.watch_window_end}"
                if site.watch_window_start
                else f"every {site.periodic_check_days} days"
            )
            if snap:
                rates_plain = _render_rates_plain(snap.analysis)
                rates_html = _render_rates_html_table(snap.analysis)
                brief = snap.analysis.executive_summary
                verbatim_html = _render_verbatim_html(snap.analysis)
                verbatim_plain = _render_verbatim_plain(snap.analysis)
            else:
                rates_plain = "  (Pending initial discovery)"
                rates_html = "<p><em>Pending initial discovery.</em></p>"
                brief = "Pending initial AI discovery."
                verbatim_html = ""
                verbatim_plain = ""

            plain_sections.append(
                f"============================================================\n"
                f"{label} [{site.state.value}]\n"
                f"URL: {site.url}\n"
                f"Next Check: {site.next_check_at or 'TBD'} ({window})\n"
                f"Brief: {brief}\n"
                f"Rates:\n{rates_plain}\n"
                f"{verbatim_plain}"
            )
            html_sections.append(
                "<div style='border:1px solid #d1d5db;border-radius:8px;padding:14px 16px;margin-bottom:16px;'>"
                f"<h3 style='margin:0 0 4px;color:#0f4c81;'>{escape_html(label)} "
                f"<span style='font-size:11px;background:#eff6ff;color:#1d4ed8;padding:2px 8px;border-radius:999px;'>{escape_html(site.state.value)}</span></h3>"
                f"<p style='margin:0 0 8px;font-size:12px;color:#4b5563;'>"
                f"<a href='{escape_html(site.url)}'>{escape_html(site.url)}</a> &bull; "
                f"Next Check: <strong>{escape_html(site.next_check_at or 'TBD')}</strong> ({escape_html(window)})</p>"
                f"<p style='margin:0 0 10px;font-size:13px;'>{escape_html(brief)}</p>"
                f"{rates_html}{verbatim_html}"
                "</div>"
            )

        plain_body = (
            f"RateWatch AI Portfolio Digest — {len(items)} Monitored Regulatory Portals\n\n"
            + "\n".join(plain_sections)
        )
        html_body = (
            "<!doctype html><html><body style='font-family:Segoe UI,Arial,sans-serif;color:#111827;line-height:1.5;max-width:780px;margin:auto;padding:20px;'>"
            "<div style='border-left:4px solid #1d4ed8;background:#eff6ff;padding:12px 16px;border-radius:4px;margin-bottom:18px;'>"
            f"<h2 style='margin:0;color:#1e3a8a;'>RateWatch AI — Current Rates Portfolio Summary</h2>"
            f"<p style='margin:4px 0 0;color:#1e40af;'>Snapshot of all {len(items)} monitored regulatory portals</p>"
            "</div>"
            + ("".join(html_sections) or "<p>No monitored sites yet.</p>")
            + "<hr style='border:none;border-top:1px solid #e5e7eb;margin:20px 0;'>"
            "<p style='font-size:12px;color:#6b7280;'>On-demand portfolio briefing generated by RateWatch AI.</p>"
            "</body></html>"
        )
        return self._dispatch(
            prefix="portfolio_summary",
            recipients=recipients,
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
        )

    def send_test_email(self, recipients: list[str]) -> EmailDeliveryResult:
        """Send a test email to verify SMTP credentials and corporate relay connectivity."""
        return self._dispatch(
            prefix="test_email",
            recipients=recipients,
            subject="[RateWatch AI] Test Notification — Setup Verified",
            plain_body="This is a test notification from RateWatch AI. Your email delivery pipeline is working.",
            html_body=(
                "<!doctype html><html><body style='font-family:Segoe UI,Arial,sans-serif;padding:20px;'>"
                "<h2 style='color:#0f4c81;'>RateWatch AI — Test Notification</h2>"
                "<p>Your free SMTP notification configuration is active and working properly.</p>"
                "</body></html>"
            ),
        )
