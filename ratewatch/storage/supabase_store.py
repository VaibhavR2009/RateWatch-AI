"""Pure-HTTPS Supabase PostgREST storage backend (supports sb_secret_ + user JWT RLS)."""

from __future__ import annotations

import json
import logging
from datetime import date, datetime, timezone
from typing import Any, Optional

import httpx

from ratewatch.models import (
    AssessmentStatus,
    ChangeEvent,
    MonitoredSite,
    RateChangeItem,
    RateHistoryRecord,
    RecurrenceType,
    ScheduleType,
    SiteAnalysisResult,
    SiteSnapshot,
    SiteState,
    TrendReport,
)

logger = logging.getLogger("ratewatch.storage.supabase")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class SupabaseStoreError(RuntimeError):
    """Raised when a Supabase PostgREST API operation fails."""


class SupabaseStore:
    """HTTPS-only Supabase PostgreSQL backend matching the Database interface.

    - For logged-in Web UI users: pass `api_key=publishable_key, bearer_token=user_jwt`
      so PostgreSQL Row Level Security (RLS) authenticates every query as that user.
    - For unattended background scheduler (`run-due`): pass `api_key=secret_key`
      (never exposed to browser or logs).
    """

    def __init__(
        self,
        *,
        supabase_url: str,
        api_key: str,
        bearer_token: str | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.base_url = supabase_url.strip().rstrip("/")
        self.rest_url = f"{self.base_url}/rest/v1"
        self.api_key = api_key.strip()
        self.bearer_token = (bearer_token or "").strip() or None
        self.timeout = timeout
        if not self.base_url.startswith("https://"):
            raise ValueError("SUPABASE_URL must use https://")
        if not self.api_key:
            raise ValueError("A Supabase API key (publishable or secret) is required.")

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "apikey": self.api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        # Only place real JWTs in Authorization: Bearer (sb_publishable_/sb_secret_ belong strictly in apikey!)
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        elif self.api_key.startswith("eyJ") and self.api_key.count(".") == 2:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if extra:
            headers.update(extra)
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        url = f"{self.rest_url}/{path.lstrip('/')}"
        try:
            with httpx.Client(verify=True, trust_env=True, timeout=self.timeout) as client:
                resp = client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=self._headers(extra_headers),
                )
        except httpx.HTTPError as exc:
            raise SupabaseStoreError(f"Supabase network error on {method} {path}: {exc}") from exc

        if resp.status_code >= 400:
            snippet = (resp.text or "")[:400]
            raise SupabaseStoreError(f"Supabase HTTP {resp.status_code} on {method} {path}: {snippet}")

        if not resp.content:
            return None
        return resp.json()

    def health_check(self) -> tuple[bool, str]:
        """Verify table accessibility and connectivity."""
        try:
            rows = self._request("GET", "sites", params={"select": "id", "limit": "1"})
            return True, f"Connected to {self.base_url} (sites table accessible, sample={len(rows or [])})"
        except Exception as exc:
            return False, str(exc)

    def _row_to_site(self, row: dict, subscribers: list[str]) -> MonitoredSite:
        tracked = row.get("tracked_urls_json") or []
        if isinstance(tracked, str):
            try:
                tracked = json.loads(tracked)
            except json.JSONDecodeError:
                tracked = []
        return MonitoredSite(
            id=int(row["id"]),
            url=str(row["url"]),
            display_name=str(row.get("display_name") or ""),
            entity_name=str(row.get("entity_name") or ""),
            jurisdiction=str(row.get("jurisdiction") or ""),
            program_name=str(row.get("program_name") or ""),
            state=SiteState(row.get("state") or "NEW"),
            assessment_status=AssessmentStatus(row.get("assessment_status") or "unknown"),
            schedule_type=ScheduleType(row.get("schedule_type") or "unknown"),
            recurrence=RecurrenceType(row.get("recurrence") or "unknown"),
            watch_window_start=row.get("watch_window_start"),
            watch_window_end=row.get("watch_window_end"),
            next_check_at=row.get("next_check_at"),
            periodic_check_days=int(row.get("periodic_check_days") or 14),
            schedule_confidence=str(row.get("schedule_confidence") or "low"),
            schedule_reasoning=str(row.get("schedule_reasoning") or ""),
            tracked_urls=[str(u) for u in tracked],
            last_content_hash=str(row.get("last_content_hash") or ""),
            last_checked_at=row.get("last_checked_at"),
            last_changed_at=row.get("last_changed_at"),
            consecutive_errors=int(row.get("consecutive_errors") or 0),
            last_error=str(row.get("last_error") or ""),
            created_at=str(row.get("created_at") or ""),
            updated_at=str(row.get("updated_at") or ""),
            subscribers=sorted(set(subscribers)),
        )

    def _fetch_subscribers_map(self, site_ids: list[int] | None = None) -> dict[int, list[str]]:
        params: dict[str, Any] = {"select": "site_id,email", "order": "email.asc"}
        if site_ids is not None:
            if not site_ids:
                return {}
            params["site_id"] = f"in.({','.join(str(i) for i in site_ids)})"
        rows = self._request("GET", "subscribers", params=params) or []
        out: dict[int, list[str]] = {}
        for r in rows:
            sid = int(r["site_id"])
            out.setdefault(sid, []).append(str(r["email"]))
        return out

    def upsert_site(
        self,
        url: str,
        emails: list[str] | None = None,
        display_name: str = "",
        actor_email: str = "system",
    ) -> tuple[MonitoredSite, bool]:
        now = _utc_now_iso()
        today = date.today().isoformat()
        existing = self._request("GET", "sites", params={"url": f"eq.{url}", "select": "*"}) or []
        if existing:
            row = existing[0]
            site_id = int(row["id"])
            created = False
            if display_name and not row.get("display_name"):
                updated = self._request(
                    "PATCH",
                    "sites",
                    params={"id": f"eq.{site_id}"},
                    json_body={"display_name": display_name[:200], "updated_at": now},
                    extra_headers={"Prefer": "return=representation"},
                )
                if updated:
                    row = updated[0]
        else:
            inserted = self._request(
                "POST",
                "sites",
                json_body={
                    "url": url,
                    "display_name": display_name[:200],
                    "state": SiteState.NEW.value,
                    "next_check_at": today,
                    "created_by": actor_email,
                    "created_at": now,
                    "updated_at": now,
                },
                extra_headers={"Prefer": "return=representation"},
            )
            row = inserted[0]
            site_id = int(row["id"])
            created = True

        if emails:
            payload = [{"site_id": site_id, "email": e, "created_at": now} for e in emails]
            self._request(
                "POST",
                "subscribers",
                params={"on_conflict": "site_id,email"},
                json_body=payload,
                extra_headers={"Prefer": "resolution=ignore-duplicates"},
            )

        subs = self._fetch_subscribers_map([site_id]).get(site_id, [])
        site = self._row_to_site(row, subs)
        self.log_audit(
            "site_added" if created else "site_subscriber_updated",
            f"{'Added' if created else 'Updated'} monitored URL {url}",
            site_id=site.id,
            actor_email=actor_email,
            details={"subscribers": site.subscribers},
        )
        return site, created

    def get_site(self, site_id: int) -> Optional[MonitoredSite]:
        rows = self._request("GET", "sites", params={"id": f"eq.{site_id}", "select": "*"}) or []
        if not rows:
            return None
        subs = self._fetch_subscribers_map([site_id]).get(site_id, [])
        return self._row_to_site(rows[0], subs)

    def get_site_by_url(self, url: str) -> Optional[MonitoredSite]:
        rows = self._request("GET", "sites", params={"url": f"eq.{url}", "select": "*"}) or []
        if not rows:
            return None
        sid = int(rows[0]["id"])
        subs = self._fetch_subscribers_map([sid]).get(sid, [])
        return self._row_to_site(rows[0], subs)

    def list_sites(self) -> list[MonitoredSite]:
        rows = self._request("GET", "sites", params={"select": "*", "order": "id.asc"}) or []
        if not rows:
            return []
        subs_map = self._fetch_subscribers_map([int(r["id"]) for r in rows])
        return [self._row_to_site(r, subs_map.get(int(r["id"]), [])) for r in rows]

    def delete_site(self, site_id: int, actor_email: str = "system") -> bool:
        deleted = self._request(
            "DELETE",
            "sites",
            params={"id": f"eq.{site_id}"},
            extra_headers={"Prefer": "return=representation"},
        ) or []
        if deleted:
            self.log_audit("site_deleted", f"Deleted site #{site_id}", site_id=None, actor_email=actor_email)
            return True
        return False

    def add_subscriber(self, site_id: int, email: str, actor_email: str = "system") -> None:
        self._request(
            "POST",
            "subscribers",
            params={"on_conflict": "site_id,email"},
            json_body={"site_id": site_id, "email": email, "created_at": _utc_now_iso()},
            extra_headers={"Prefer": "resolution=ignore-duplicates"},
        )
        self.log_audit("subscriber_added", f"Added subscriber {email}", site_id=site_id, actor_email=actor_email)

    def remove_subscriber(self, site_id: int, email: str, actor_email: str = "system") -> None:
        self._request(
            "DELETE",
            "subscribers",
            params={"site_id": f"eq.{site_id}", "email": f"eq.{email}"},
        )
        self.log_audit("subscriber_removed", f"Removed subscriber {email}", site_id=site_id, actor_email=actor_email)

    def set_site_paused(self, site_id: int, paused: bool, actor_email: str = "system") -> Optional[MonitoredSite]:
        site = self.get_site(site_id)
        if not site:
            return None
        if paused:
            new_state = SiteState.PAUSED.value
        elif not site.last_checked_at:
            new_state = SiteState.NEW.value
        elif site.schedule_type == ScheduleType.FIXED_WINDOW:
            new_state = SiteState.DORMANT.value
        else:
            new_state = SiteState.PERIODIC.value

        rows = self._request(
            "PATCH",
            "sites",
            params={"id": f"eq.{site_id}"},
            json_body={"state": new_state, "updated_at": _utc_now_iso()},
            extra_headers={"Prefer": "return=representation"},
        ) or []
        self.log_audit(
            "site_paused" if paused else "site_resumed",
            f"Set site #{site_id} state to {new_state}",
            site_id=site_id,
            actor_email=actor_email,
        )
        return self._row_to_site(rows[0], site.subscribers) if rows else None

    def update_site_after_analysis(
        self,
        site_id: int,
        *,
        analysis: SiteAnalysisResult,
        state: SiteState,
        watch_window_start: Optional[str],
        watch_window_end: Optional[str],
        next_check_at: Optional[str],
        content_hash: str,
        changed: bool,
    ) -> MonitoredSite:
        now = _utc_now_iso()
        existing = self.get_site(site_id)
        display_name = existing.display_name if (existing and existing.display_name) else (
            f"{analysis.jurisdiction} — {analysis.program_name}"
            if analysis.jurisdiction and analysis.program_name
            else analysis.program_name or analysis.entity_name
        )
        tracked_urls = list(dict.fromkeys([u for u in analysis.tracked_urls if u]))
        payload: dict[str, Any] = {
            "display_name": display_name[:200],
            "entity_name": analysis.entity_name[:200],
            "jurisdiction": analysis.jurisdiction[:120],
            "program_name": analysis.program_name[:200],
            "state": state.value,
            "assessment_status": analysis.assessment_status.value,
            "schedule_type": analysis.schedule.schedule_type.value,
            "recurrence": analysis.schedule.recurrence.value,
            "watch_window_start": watch_window_start,
            "watch_window_end": watch_window_end,
            "next_check_at": next_check_at,
            "periodic_check_days": analysis.schedule.periodic_check_days,
            "schedule_confidence": analysis.schedule.confidence,
            "schedule_reasoning": analysis.schedule.reasoning[:1000],
            "tracked_urls_json": tracked_urls,
            "last_content_hash": content_hash,
            "last_checked_at": now,
            "consecutive_errors": 0,
            "last_error": "",
            "updated_at": now,
        }
        if changed:
            payload["last_changed_at"] = now
        rows = self._request(
            "PATCH",
            "sites",
            params={"id": f"eq.{site_id}"},
            json_body=payload,
            extra_headers={"Prefer": "return=representation"},
        ) or []
        subs = existing.subscribers if existing else self._fetch_subscribers_map([site_id]).get(site_id, [])
        return self._row_to_site(rows[0], subs)

    def update_site_schedule_check(
        self,
        site_id: int,
        *,
        state: SiteState,
        next_check_at: Optional[str],
        watch_window_start: Optional[str] = None,
        watch_window_end: Optional[str] = None,
        content_hash: Optional[str] = None,
        mark_checked: bool = True,
    ) -> MonitoredSite:
        now = _utc_now_iso()
        existing = self.get_site(site_id)
        payload: dict[str, Any] = {
            "state": state.value,
            "next_check_at": next_check_at,
            "consecutive_errors": 0,
            "last_error": "",
            "updated_at": now,
        }
        if watch_window_start is not None:
            payload["watch_window_start"] = watch_window_start
        if watch_window_end is not None:
            payload["watch_window_end"] = watch_window_end
        if content_hash is not None:
            payload["last_content_hash"] = content_hash
        if mark_checked:
            payload["last_checked_at"] = now

        rows = self._request(
            "PATCH",
            "sites",
            params={"id": f"eq.{site_id}"},
            json_body=payload,
            extra_headers={"Prefer": "return=representation"},
        ) or []
        subs = existing.subscribers if existing else self._fetch_subscribers_map([site_id]).get(site_id, [])
        return self._row_to_site(rows[0], subs)

    def record_site_error(self, site_id: int, error_message: str, retry_date: str) -> None:
        existing = self.get_site(site_id)
        errs = (existing.consecutive_errors if existing else 0) + 1
        current_state = existing.state.value if existing else SiteState.ERROR.value
        new_state = SiteState.ERROR.value if errs >= 3 else current_state
        self._request(
            "PATCH",
            "sites",
            params={"id": f"eq.{site_id}"},
            json_body={
                "state": new_state,
                "consecutive_errors": errs,
                "last_error": error_message[:1000],
                "next_check_at": retry_date,
                "updated_at": _utc_now_iso(),
            },
        )
        self.log_audit("site_error", error_message[:500], site_id=site_id)

    def _row_to_snapshot(self, r: dict) -> SiteSnapshot:
        raw_analysis = r["analysis_json"]
        analysis = (
            SiteAnalysisResult.model_validate(raw_analysis)
            if isinstance(raw_analysis, dict)
            else SiteAnalysisResult.model_validate_json(raw_analysis)
        )
        return SiteSnapshot(
            id=int(r["id"]),
            site_id=int(r["site_id"]),
            captured_at=str(r["captured_at"]),
            content_hash=str(r.get("content_hash") or ""),
            analysis=analysis,
            pages_visited=int(r.get("pages_visited") or 0),
            llm_calls_used=int(r.get("llm_calls_used") or 0),
        )

    def save_snapshot(
        self,
        site_id: int,
        *,
        content_hash: str,
        analysis: SiteAnalysisResult,
        pages_visited: int,
        llm_calls_used: int,
    ) -> SiteSnapshot:
        now = _utc_now_iso()
        rows = self._request(
            "POST",
            "snapshots",
            json_body={
                "site_id": site_id,
                "captured_at": now,
                "content_hash": content_hash,
                "analysis_json": analysis.model_dump(mode="json"),
                "official_announcement_verbatim": analysis.official_announcement_verbatim[:4000],
                "verbatim_source_url": analysis.verbatim_source_url[:500],
                "verbatim_verified": bool(analysis.verbatim_verified),
                "pages_visited": pages_visited,
                "llm_calls_used": llm_calls_used,
            },
            extra_headers={"Prefer": "return=representation"},
        )
        snap = self._row_to_snapshot(rows[0])
        self.record_rate_history(site_id, snap.id, analysis, captured_at=snap.captured_at)
        return snap

    def record_rate_history(
        self,
        site_id: int,
        snapshot_id: Optional[int],
        analysis: SiteAnalysisResult,
        *,
        captured_at: str | None = None,
    ) -> None:
        """Persist current & site-archived historical rates into time-series `rate_history`."""
        ts = captured_at or _utc_now_iso()
        existing = self.list_rate_history(site_id, limit=300)
        seen_keys = {
            (
                h.rate_name.strip().lower(),
                (h.effective_start or "").strip(),
                h.rate_value.strip().lower(),
            )
            for h in existing
        }

        to_insert: list[dict[str, Any]] = []
        for r in analysis.rates:
            key = (r.rate_name.strip().lower(), (r.effective_start or "").strip(), r.rate_value.strip().lower())
            if key in seen_keys:
                continue
            seen_keys.add(key)
            to_insert.append(
                {
                    "site_id": site_id,
                    "snapshot_id": snapshot_id,
                    "captured_at": ts,
                    "rate_name": r.rate_name[:200],
                    "rate_value": r.rate_value[:160],
                    "numeric_value": r.numeric_value,
                    "unit": r.unit,
                    "effective_start": r.effective_start,
                    "effective_end": r.effective_end,
                    "applies_to": r.applies_to[:300],
                    "verbatim_excerpt": r.verbatim_excerpt[:1000],
                    "source_url": r.source_url[:500],
                    "is_historical_backfill": False,
                }
            )

        for hr in analysis.historical_rates[:20]:
            key = (hr.rate_name.strip().lower(), (hr.effective_start or "").strip(), hr.rate_value.strip().lower())
            if key in seen_keys:
                continue
            seen_keys.add(key)
            to_insert.append(
                {
                    "site_id": site_id,
                    "snapshot_id": snapshot_id,
                    "captured_at": ts,
                    "rate_name": hr.rate_name[:200],
                    "rate_value": hr.rate_value[:160],
                    "numeric_value": hr.numeric_value,
                    "unit": hr.unit,
                    "effective_start": hr.effective_start,
                    "effective_end": hr.effective_end,
                    "applies_to": hr.applies_to[:300],
                    "verbatim_excerpt": "",
                    "source_url": hr.source_url[:500],
                    "is_historical_backfill": True,
                }
            )

        if to_insert:
            self._request("POST", "rate_history", json_body=to_insert)

    def list_rate_history(self, site_id: int, limit: int = 200) -> list[RateHistoryRecord]:
        rows = self._request(
            "GET",
            "rate_history",
            params={
                "site_id": f"eq.{site_id}",
                "select": "*",
                "order": "effective_start.desc.nullslast,captured_at.desc",
                "limit": str(limit),
            },
        ) or []
        return [
            RateHistoryRecord(
                id=int(r["id"]),
                site_id=int(r["site_id"]),
                snapshot_id=int(r["snapshot_id"]) if r.get("snapshot_id") is not None else None,
                captured_at=str(r.get("captured_at") or ""),
                rate_name=str(r["rate_name"]),
                rate_value=str(r["rate_value"]),
                numeric_value=r.get("numeric_value"),
                unit=str(r.get("unit") or "percent"),
                effective_start=r.get("effective_start"),
                effective_end=r.get("effective_end"),
                applies_to=str(r.get("applies_to") or ""),
                verbatim_excerpt=str(r.get("verbatim_excerpt") or ""),
                source_url=str(r.get("source_url") or ""),
                is_historical_backfill=bool(r.get("is_historical_backfill")),
            )
            for r in rows
        ]

    def get_latest_snapshot(self, site_id: int) -> Optional[SiteSnapshot]:
        rows = self._request(
            "GET",
            "snapshots",
            params={"site_id": f"eq.{site_id}", "select": "*", "order": "id.desc", "limit": "1"},
        ) or []
        return self._row_to_snapshot(rows[0]) if rows else None

    def list_snapshots(self, site_id: int, limit: int = 20) -> list[SiteSnapshot]:
        rows = self._request(
            "GET",
            "snapshots",
            params={"site_id": f"eq.{site_id}", "select": "*", "order": "id.desc", "limit": str(limit)},
        ) or []
        return [self._row_to_snapshot(r) for r in rows]

    def _row_to_change_event(self, r: dict) -> ChangeEvent:
        raw_changes = r.get("changes_json") or []
        if isinstance(raw_changes, str):
            raw_changes = json.loads(raw_changes)
        raw_trend = r.get("trend_report_json")
        trend = None
        if raw_trend:
            trend = (
                TrendReport.model_validate(raw_trend)
                if isinstance(raw_trend, dict)
                else TrendReport.model_validate_json(raw_trend)
            )
        return ChangeEvent(
            id=int(r["id"]),
            site_id=int(r["site_id"]),
            detected_at=str(r["detected_at"]),
            old_snapshot_id=int(r["old_snapshot_id"]) if r.get("old_snapshot_id") is not None else None,
            new_snapshot_id=int(r["new_snapshot_id"]),
            category=str(r["category"]),
            summary=str(r.get("summary") or ""),
            changes=[RateChangeItem.model_validate(c) for c in raw_changes],
            exact_verbatim_wording=str(r.get("exact_verbatim_wording") or ""),
            verbatim_source_url=str(r.get("verbatim_source_url") or ""),
            trend_report=trend,
            notified=bool(r.get("notified")),
            notification_details=str(r.get("notification_details") or ""),
        )

    def save_change_event(
        self,
        site_id: int,
        *,
        old_snapshot_id: Optional[int],
        new_snapshot_id: int,
        category: str,
        summary: str,
        changes: list[RateChangeItem],
        exact_verbatim_wording: str = "",
        verbatim_source_url: str = "",
        trend_report: Optional[TrendReport] = None,
        notified: bool = False,
        notification_details: str = "",
    ) -> ChangeEvent:
        now = _utc_now_iso()
        rows = self._request(
            "POST",
            "change_events",
            json_body={
                "site_id": site_id,
                "detected_at": now,
                "old_snapshot_id": old_snapshot_id,
                "new_snapshot_id": new_snapshot_id,
                "category": category,
                "summary": summary,
                "changes_json": [c.model_dump(mode="json") for c in changes],
                "exact_verbatim_wording": exact_verbatim_wording[:4000],
                "verbatim_source_url": verbatim_source_url[:500],
                "trend_report_json": trend_report.model_dump(mode="json") if trend_report else None,
                "notified": notified,
                "notification_details": notification_details[:1000],
            },
            extra_headers={"Prefer": "return=representation"},
        )
        return self._row_to_change_event(rows[0])

    def mark_change_notified(self, event_id: int, notified: bool, details: str) -> None:
        self._request(
            "PATCH",
            "change_events",
            params={"id": f"eq.{event_id}"},
            json_body={"notified": notified, "notification_details": details[:1000]},
        )

    def list_change_events(self, site_id: Optional[int] = None, limit: int = 30) -> list[ChangeEvent]:
        params: dict[str, Any] = {"select": "*", "order": "id.desc", "limit": str(limit)}
        if site_id is not None:
            params["site_id"] = f"eq.{site_id}"
        rows = self._request("GET", "change_events", params=params) or []
        return [self._row_to_change_event(r) for r in rows]

    def increment_api_usage(self, input_tokens: int = 0, output_tokens: int = 0) -> int:
        today = datetime.now(timezone.utc).date().isoformat()
        try:
            res = self._request(
                "POST",
                "rpc/increment_api_usage",
                json_body={
                    "p_usage_date": today,
                    "p_input_tokens": max(0, input_tokens),
                    "p_output_tokens": max(0, output_tokens),
                },
            )
            return int(res) if res is not None else 1
        except Exception as exc:
            logger.warning("RPC increment_api_usage fallback (%s)", exc)
            cur = self.get_today_api_usage()
            new_req = cur["requests"] + 1
            self._request(
                "POST",
                "api_usage",
                params={"on_conflict": "usage_date"},
                json_body={
                    "usage_date": today,
                    "request_count": new_req,
                    "input_tokens": cur["input_tokens"] + max(0, input_tokens),
                    "output_tokens": cur["output_tokens"] + max(0, output_tokens),
                },
                extra_headers={"Prefer": "resolution=merge-duplicates"},
            )
            return new_req

    def get_today_api_usage(self) -> dict[str, int]:
        today = datetime.now(timezone.utc).date().isoformat()
        rows = self._request(
            "GET",
            "api_usage",
            params={"usage_date": f"eq.{today}", "select": "request_count,input_tokens,output_tokens"},
        ) or []
        if not rows:
            return {"requests": 0, "input_tokens": 0, "output_tokens": 0}
        r = rows[0]
        return {
            "requests": int(r.get("request_count") or 0),
            "input_tokens": int(r.get("input_tokens") or 0),
            "output_tokens": int(r.get("output_tokens") or 0),
        }

    def log_audit(
        self,
        event_type: str,
        message: str,
        *,
        site_id: Optional[int] = None,
        actor_email: str = "system",
        details: Optional[dict] = None,
    ) -> None:
        try:
            self._request(
                "POST",
                "audit_log",
                json_body={
                    "created_at": _utc_now_iso(),
                    "site_id": site_id,
                    "actor_email": actor_email[:200],
                    "event_type": event_type[:80],
                    "message": message[:1000],
                    "details_json": details or {},
                },
            )
        except Exception as exc:
            logger.debug("Audit log write skipped: %s", exc)

    def list_audit_logs(self, limit: int = 50) -> list[dict]:
        rows = self._request(
            "GET",
            "audit_log",
            params={"select": "*", "order": "id.desc", "limit": str(limit)},
        ) or []
        return [
            {
                "id": int(r["id"]),
                "created_at": str(r["created_at"]),
                "site_id": r.get("site_id"),
                "actor_email": str(r.get("actor_email") or "system"),
                "event_type": str(r["event_type"]),
                "message": str(r["message"]),
                "details": r.get("details_json") if isinstance(r.get("details_json"), dict) else {},
            }
            for r in rows
        ]
