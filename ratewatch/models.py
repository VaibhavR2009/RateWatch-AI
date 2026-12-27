"""Strict Pydantic data models for rates, schedules, agent outputs, and diffs."""

from __future__ import annotations

from datetime import date, datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator


class SiteState(str, Enum):
    NEW = "NEW"
    DORMANT = "DORMANT"
    WATCHING = "WATCHING"
    EXTENDED_WATCH = "EXTENDED_WATCH"
    PERIODIC = "PERIODIC"
    PAUSED = "PAUSED"
    ERROR = "ERROR"


class AssessmentStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED_OR_NONE = "suspended_or_none"
    PENDING = "pending"
    UNKNOWN = "unknown"


class ScheduleType(str, Enum):
    FIXED_WINDOW = "fixed_window"
    PERIODIC = "periodic"
    UNKNOWN = "unknown"


class RecurrenceType(str, Enum):
    ANNUAL = "annual"
    SEMI_ANNUAL = "semi_annual"
    QUARTERLY = "quarterly"
    EVENT_DRIVEN = "event_driven"
    UNKNOWN = "unknown"


class RateItem(BaseModel):
    """A single extracted assessment, surcharge, fee, or statutory rate."""

    rate_name: str = Field(
        description="Official name of the rate, surcharge, or assessment (e.g. 'Second Injury Fund Surcharge')."
    )
    rate_value: str = Field(
        description="Exact published rate text as stated on the website (e.g. '3.0%', '0.00% (No active assessment)', '$25.00')."
    )
    numeric_value: Optional[float] = Field(
        default=None,
        description="Numeric value if applicable (e.g. 3.0 for 3.0%, 0.0 for none/suspended).",
    )
    unit: Literal["percent", "dollars", "per_policy", "millage", "other"] = Field(
        default="percent",
        description="Unit of the rate.",
    )
    effective_start: Optional[str] = Field(
        default=None,
        description="Effective start date (YYYY-MM-DD preferred, or descriptive period if exact date unavailable).",
    )
    effective_end: Optional[str] = Field(
        default=None,
        description="Effective end date (YYYY-MM-DD preferred, or null if open-ended/until further notice).",
    )
    applies_to: str = Field(
        default="",
        description="Who/what the rate applies to (e.g., 'Private insurers (Plan 2)', 'Self-insured employers').",
    )
    notes: str = Field(
        default="",
        description="Important factual conditions, caps, statutory citations, or collection details.",
    )
    verbatim_excerpt: str = Field(
        default="",
        description=(
            "EXACT word-for-word sentence, line, or table row copied directly from the official webpage "
            "or PDF stating this rate and effective date. Do NOT paraphrase."
        ),
    )
    source_url: str = Field(
        default="",
        description="Exact webpage or PDF URL where this rate was directly verified.",
    )


class HistoricalRatePoint(BaseModel):
    """A historical (past-year) rate entry extracted from archive tables on the official website."""

    rate_name: str = Field(description="Name of the assessment/surcharge.")
    rate_value: str = Field(description="Published rate text for that historical period (e.g., '1.0%', '0.005812').")
    numeric_value: Optional[float] = Field(default=None)
    unit: Literal["percent", "dollars", "per_policy", "millage", "other"] = Field(default="percent")
    effective_start: Optional[str] = Field(default=None, description="Start date YYYY-MM-DD or year (e.g. '2024-07-01').")
    effective_end: Optional[str] = Field(default=None, description="End date YYYY-MM-DD if known.")
    applies_to: str = Field(default="")
    source_url: str = Field(default="")


class PostingSchedule(BaseModel):
    """When the agency publishes or updates assessment/surcharge rates next."""

    schedule_type: ScheduleType = Field(
        default=ScheduleType.UNKNOWN,
        description=(
            "'fixed_window' when rates are posted on a predictable date/month/window "
            "(e.g., every April, by October 31, or before July 1 fiscal year); "
            "'periodic' when event-driven or determined at periodic board meetings; "
            "'unknown' if no cadence information exists."
        ),
    )
    next_watch_start: Optional[str] = Field(
        default=None,
        description=(
            "ISO date YYYY-MM-DD when daily checking should BEGIN for the NEXT unpublished rate cycle. "
            "Must be in the future relative to today (or today if currently inside the active announcement window)."
        ),
    )
    next_watch_end: Optional[str] = Field(
        default=None,
        description=(
            "ISO date YYYY-MM-DD when the expected daily announcement window ENDS "
            "(e.g., end of April = YYYY-04-30, or ~7 days after the statutory deadline)."
        ),
    )
    expected_effective_date: Optional[str] = Field(
        default=None,
        description="ISO date YYYY-MM-DD when the NEXT unpublished rate cycle is expected to take effect.",
    )
    recurrence: RecurrenceType = Field(default=RecurrenceType.UNKNOWN)
    periodic_check_days: int = Field(
        default=14,
        ge=1,
        le=90,
        description="Used only for periodic/event-driven sites without a fixed annual posting month.",
    )
    confidence: Literal["high", "medium", "low"] = Field(default="low")
    reasoning: str = Field(
        default="",
        description="Exact evidence or quote from the website explaining why this posting window was chosen.",
    )

    @field_validator("next_watch_start", "next_watch_end", "expected_effective_date")
    @classmethod
    def normalize_iso_date(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        s = v.strip()
        if not s or s.lower() in {"none", "null", "n/a", "unknown"}:
            return None
        # Validate YYYY-MM-DD format if possible; if malformed, return None rather than crashing.
        try:
            parsed = date.fromisoformat(s[:10])
            return parsed.isoformat()
        except ValueError:
            return None


class SiteAnalysisResult(BaseModel):
    """Complete structured output produced by the Gemini Navigation & Extraction Agent."""

    entity_name: str = Field(description="Official agency, department, or guaranty association name.")
    jurisdiction: str = Field(description="State, country, or regulatory jurisdiction (e.g. 'Montana (MT)').")
    program_name: str = Field(description="Name of the assessment, surcharge, or fund program.")
    assessment_status: AssessmentStatus = Field(
        default=AssessmentStatus.ACTIVE,
        description="'active' if rates are currently levied; 'suspended_or_none' if 0% / no active assessment.",
    )
    rates: list[RateItem] = Field(
        default_factory=list,
        description="All current/latest official assessment or surcharge rates found on the website.",
    )
    historical_summary: str = Field(
        default="",
        description="Brief factual summary of prior years/cycles mentioned on the site (useful to infer cadence).",
    )
    historical_rates: list[HistoricalRatePoint] = Field(
        default_factory=list,
        description=(
            "Up to 15 prior-year/historical rate entries explicitly published on the site or archive tables "
            "(used to seed multi-year trend reports in Supabase)."
        ),
    )
    official_announcement_verbatim: str = Field(
        default="",
        description=(
            "EXACT word-for-word official wording (1-3 key paragraphs or rate notice block, up to ~1800 chars) "
            "copied VERBATIM from the official webpage or PDF announcing the current assessment/surcharge rates. "
            "NEVER paraphrase or rewrite."
        ),
    )
    verbatim_source_url: str = Field(
        default="",
        description="Exact webpage or PDF URL containing official_announcement_verbatim.",
    )
    verbatim_verified: bool = Field(
        default=False,
        description="Set programmatically to True when exact wording is verified against the raw fetched document.",
    )
    schedule: PostingSchedule = Field(default_factory=PostingSchedule)
    tracked_urls: list[str] = Field(
        default_factory=list,
        description="List of specific webpage and PDF URLs visited that hold the authoritative rate data.",
    )
    executive_summary: str = Field(
        default="",
        description="Clear 2-4 sentence brief summarizing current rates, effective period, and next expected posting.",
    )


class TrendMetric(BaseModel):
    """Multi-year statistical comparison for one rate series."""

    rate_name: str
    previous_value: str = ""
    current_value: str = ""
    delta_description: str = Field(
        default="",
        description="Exact change vs prior cycle (e.g., '+0.25 percentage points (+11.1% YoY)' or 'Unchanged at 3.0% cap').",
    )
    historical_min: str = ""
    historical_max: str = ""
    data_points_analyzed: int = 0
    direction: Literal["increasing", "decreasing", "stable", "reinstated", "suspended", "insufficient_history"] = "stable"


class TrendReport(BaseModel):
    """Gemini-generated multi-year trend report grounded in Supabase historical rate records."""

    headline: str = Field(description="Crisp 1-sentence trend takeaway for compliance leadership.")
    direction: Literal[
        "increasing", "decreasing", "stable", "reinstated", "suspended", "mixed", "insufficient_history"
    ] = Field(default="insufficient_history")
    executive_brief: str = Field(
        description="Concise 2-4 sentence analytical brief explaining multi-year trajectory, YoY delta, and budget/compliance impact."
    )
    key_metrics: list[TrendMetric] = Field(default_factory=list)
    historical_observations: list[str] = Field(
        default_factory=list,
        description="3-5 factual bullet observations grounded strictly in historical records.",
    )
    outlook_note: str = Field(
        default="",
        description="Factual forward-looking note grounded in stated statutory formulas, caps, or board schedules.",
    )
    records_analyzed: int = 0


class RateHistoryRecord(BaseModel):
    """Single stored time-series rate record from Supabase/SQLite rate_history."""

    id: int = 0
    site_id: int
    snapshot_id: Optional[int] = None
    captured_at: str = ""
    rate_name: str
    rate_value: str
    numeric_value: Optional[float] = None
    unit: str = "percent"
    effective_start: Optional[str] = None
    effective_end: Optional[str] = None
    applies_to: str = ""
    verbatim_excerpt: str = ""
    source_url: str = ""
    is_historical_backfill: bool = False


class RateChangeItem(BaseModel):
    """A single rate-level change detected between two snapshots."""

    change_type: Literal["added", "removed", "modified", "period_rolled_forward", "status_changed"]
    rate_name: str
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    old_effective: Optional[str] = None
    new_effective: Optional[str] = None
    details: str = ""


class ChangeVerificationResult(BaseModel):
    """Result of comparing a newly extracted analysis against the previous stored baseline."""

    material_change: bool = Field(
        description="True ONLY if actual rates, assessment active/inactive status, or effective periods changed/rolled forward."
    )
    change_category: Literal[
        "rates_updated", "schedule_updated", "no_material_change"
    ] = Field(default="no_material_change")
    summary: str = Field(
        default="",
        description="Human-readable summary of exactly what changed (suitable for email notification).",
    )
    changes: list[RateChangeItem] = Field(default_factory=list)


class MonitoredSite(BaseModel):
    """Database representation of a monitored regulatory website."""

    id: int
    url: str
    display_name: str = ""
    entity_name: str = ""
    jurisdiction: str = ""
    program_name: str = ""
    state: SiteState = SiteState.NEW
    assessment_status: AssessmentStatus = AssessmentStatus.UNKNOWN
    schedule_type: ScheduleType = ScheduleType.UNKNOWN
    recurrence: RecurrenceType = RecurrenceType.UNKNOWN
    watch_window_start: Optional[str] = None
    watch_window_end: Optional[str] = None
    next_check_at: Optional[str] = None
    periodic_check_days: int = 14
    schedule_confidence: str = "low"
    schedule_reasoning: str = ""
    tracked_urls: list[str] = Field(default_factory=list)
    last_content_hash: str = ""
    last_checked_at: Optional[str] = None
    last_changed_at: Optional[str] = None
    consecutive_errors: int = 0
    last_error: str = ""
    created_at: str = ""
    updated_at: str = ""
    subscribers: list[str] = Field(default_factory=list)


class SiteSnapshot(BaseModel):
    """Immutable historical snapshot of extracted rates for a site."""

    id: int
    site_id: int
    captured_at: str
    content_hash: str
    analysis: SiteAnalysisResult
    pages_visited: int = 0
    llm_calls_used: int = 0


class ChangeEvent(BaseModel):
    """Recorded material change event, exact official wording, trend report, and notification status."""

    id: int
    site_id: int
    detected_at: str
    old_snapshot_id: Optional[int] = None
    new_snapshot_id: int
    category: str
    summary: str
    changes: list[RateChangeItem] = Field(default_factory=list)
    exact_verbatim_wording: str = ""
    verbatim_source_url: str = ""
    trend_report: Optional[TrendReport] = None
    notified: bool = False
    notification_details: str = ""


class RunReport(BaseModel):
    """Summary of a single due-check execution."""

    started_at: datetime
    finished_at: datetime
    sites_evaluated: int = 0
    sites_skipped_dormant: int = 0
    sites_skipped_unchanged_hash: int = 0
    sites_analyzed_with_llm: int = 0
    updates_detected: int = 0
    emails_sent: int = 0
    errors: int = 0
    details: list[dict] = Field(default_factory=list)
