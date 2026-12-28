"""Configuration management with secure defaults and secret redaction."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict


def get_project_root() -> Path:
    """Dynamically resolve the RateWatch project root with zero hardcoded paths.

    Honors RATEWATCH_HOME if explicitly set; otherwise derives the root directory
    containing the `ratewatch` package from `__file__`.
    """
    override = os.environ.get("RATEWATCH_HOME", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parent.parent


def resolve_env_file() -> Path:
    """Locate the active .env file dynamically regardless of current working directory."""
    override = os.environ.get("RATEWATCH_ENV_FILE", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    root_env = get_project_root() / ".env"
    if root_env.exists():
        return root_env
    cwd_env = Path.cwd() / ".env"
    if cwd_env.exists():
        return cwd_env
    return root_env


def _is_blank(val: object) -> bool:
    if val is None:
        return True
    if isinstance(val, str):
        return val.strip() == ""
    if isinstance(val, SecretStr):
        return val.get_secret_value().strip() == ""
    return False


class _NonEmptyDotEnvSource(PydanticBaseSettingsSource):
    """Prioritizes non-empty .env entries over stale IDE/shell environment variables.

    Blank entries in .env (e.g. `SMTP_PASSWORD=`) still fall through to `os.environ`.
    """

    def __init__(self, settings_cls: type[BaseSettings], inner: PydanticBaseSettingsSource) -> None:
        super().__init__(settings_cls)
        self._inner = inner

    def get_field_value(self, field, field_name: str):
        val, key, is_complex = self._inner.get_field_value(field, field_name)
        if _is_blank(val):
            return None, key, is_complex
        return val, key, is_complex

    def __call__(self) -> dict:
        raw = self._inner()
        return {k: v for k, v in raw.items() if not _is_blank(v)}


class Settings(BaseSettings):
    """Application settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=None,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            _NonEmptyDotEnvSource(settings_cls, dotenv_settings),
            env_settings,
            file_secret_settings,
        )

    # --- Gemini API (Free Tier) ---
    gemini_api_key: SecretStr = Field(default=SecretStr(""))
    gemini_model: str = Field(default="gemini-3.5-flash-lite")
    gemini_fallback_models: str = Field(
        default="gemini-3.5-flash,gemini-3.1-flash-lite,gemini-flash-lite-latest,gemini-flash-latest"
    )
    gemini_max_rpm: int = Field(default=8, ge=1, le=60)
    gemini_max_rpd: int = Field(default=200, ge=1, le=5000)

    # --- Storage & Runtime ---
    # Backend: 'auto' (uses Supabase when SUPABASE_URL + key configured, else local SQLite),
    #          'supabase', or 'sqlite'
    storage_backend: Literal["auto", "supabase", "sqlite"] = Field(default="auto")
    data_dir: Path = Field(default=Path("data"))
    db_path: Path = Field(default=Path("data/ratewatch.db"))
    log_level: str = Field(default="INFO")
    max_concurrency: int = Field(default=2, ge=1, le=10)
    max_agent_steps: int = Field(default=8, ge=1, le=15)

    # --- Supabase Backend & Auth (Free Tier, HTTPS Port 443) ---
    supabase_url: str = Field(default="")
    supabase_publishable_key: SecretStr = Field(default=SecretStr(""))
    # Server-side secret key (sb_secret_... or legacy service_role) for unattended daily scheduler (`run-due`)
    supabase_secret_key: SecretStr = Field(default=SecretStr(""))
    # Auth mode: 'auto' (uses Supabase Email/Password Auth when configured), 'supabase', or 'local_token'
    auth_mode: Literal["auto", "supabase", "local_token"] = Field(default="auto")
    # Invite-only by default (recommended for office security; accounts created in Supabase Dashboard)
    allow_public_signup: bool = Field(default=False)

    # --- Security & Network ---
    require_https: bool = Field(default=True)
    allow_same_registrable_domain: bool = Field(default=True)
    extra_allowed_domains: str = Field(default="")
    http_timeout_seconds: float = Field(default=25.0, ge=5.0, le=120.0)
    max_html_bytes: int = Field(default=5 * 1024 * 1024)
    max_pdf_bytes: int = Field(default=15 * 1024 * 1024)
    max_redirects: int = Field(default=5, ge=0, le=10)
    user_agent: str = Field(
        default="RateWatchAI/1.0 (+ComplianceRateMonitor; respectful-low-volume)"
    )

    # --- Scheduler ---
    daily_run_hour: int = Field(default=8, ge=0, le=23)
    daily_run_minute: int = Field(default=0, ge=0, le=59)
    extended_watch_days: int = Field(default=45, ge=7, le=180)
    extended_watch_interval_days: int = Field(default=3, ge=1, le=30)
    default_periodic_days: int = Field(default=14, ge=1, le=90)

    # --- Email Notifications (100% Free SMTP) ---
    smtp_enabled: bool = Field(default=False)
    smtp_host: str = Field(default="smtp.gmail.com")
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_security: Literal["starttls", "ssl", "internal_relay"] = Field(default="starttls")
    smtp_username: str = Field(default="")
    smtp_password: SecretStr = Field(default=SecretStr(""))
    smtp_from_email: str = Field(default="")
    smtp_from_name: str = Field(default="RateWatch AI Monitor")
    default_notify_emails: str = Field(default="")
    notify_on_initial_discovery: bool = Field(default=True)

    # --- Local Web Dashboard Security ---
    web_host: str = Field(default="127.0.0.1")
    web_port: int = Field(default=8765, ge=1024, le=65535)
    web_access_token: SecretStr = Field(default=SecretStr(""))

    @field_validator("web_host")
    @classmethod
    def enforce_loopback_host(cls, v: str) -> str:
        allowed = {"127.0.0.1", "localhost", "::1"}
        if v.strip().lower() not in allowed:
            raise ValueError(
                f"WEB_HOST must be loopback ({', '.join(sorted(allowed))}) for security; got {v!r}"
            )
        return v.strip()

    @model_validator(mode="after")
    def resolve_relative_paths(self) -> "Settings":
        """Anchor relative data_dir / db_path to dynamic project root so running from any CWD works."""
        root = get_project_root()
        if not self.data_dir.is_absolute():
            self.data_dir = (root / self.data_dir).resolve()
        else:
            self.data_dir = self.data_dir.resolve()
        if not self.db_path.is_absolute():
            self.db_path = (root / self.db_path).resolve()
        else:
            self.db_path = self.db_path.resolve()
        return self

    @property
    def fallback_models_list(self) -> list[str]:
        return [m.strip() for m in self.gemini_fallback_models.split(",") if m.strip()]

    @property
    def extra_allowed_domains_set(self) -> set[str]:
        return {
            d.strip().lower().lstrip(".")
            for d in self.extra_allowed_domains.split(",")
            if d.strip()
        }

    @property
    def default_notify_emails_list(self) -> list[str]:
        return [e.strip() for e in self.default_notify_emails.split(",") if e.strip()]

    @property
    def outbox_dir(self) -> Path:
        return self.data_dir / "outbox"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def lock_file_path(self) -> Path:
        return self.data_dir / "run.lock"

    def ensure_directories(self) -> None:
        """Create required runtime directories safely."""
        for path in (self.data_dir, self.outbox_dir, self.logs_dir, self.db_path.parent):
            path.mkdir(parents=True, exist_ok=True)

    def get_or_create_ui_token(self) -> str:
        """Return configured UI token or persist a strong random local token."""
        configured = self.web_access_token.get_secret_value().strip()
        if configured:
            return configured
        self.ensure_directories()
        token_path = self.data_dir / ".ui_token"
        if token_path.exists():
            existing = token_path.read_text(encoding="utf-8").strip()
            if len(existing) >= 32:
                return existing
        token = secrets.token_urlsafe(32)
        token_path.write_text(token, encoding="utf-8")
        try:
            from ratewatch.security.files import restrict_file_permissions

            restrict_file_permissions(token_path)
        except Exception:
            pass
        return token

    @field_validator("supabase_url")
    @classmethod
    def validate_supabase_url(cls, v: str) -> str:
        cleaned = (v or "").strip().rstrip("/")
        if not cleaned:
            return ""
        if not cleaned.startswith("https://"):
            raise ValueError("SUPABASE_URL must use https:// for security.")
        return cleaned

    @property
    def supabase_configured(self) -> bool:
        return bool(
            self.supabase_url
            and (
                self.supabase_publishable_key.get_secret_value().strip()
                or self.supabase_secret_key.get_secret_value().strip()
            )
        )

    @property
    def effective_storage_backend(self) -> Literal["supabase", "sqlite"]:
        if self.storage_backend == "sqlite":
            return "sqlite"
        if self.storage_backend == "supabase":
            return "supabase"
        # In 'auto' mode, use Supabase when URL + server secret key are configured
        if self.supabase_url and self.supabase_secret_key.get_secret_value().strip():
            return "supabase"
        return "sqlite"

    @property
    def effective_auth_mode(self) -> Literal["supabase", "local_token"]:
        if self.auth_mode == "local_token":
            return "local_token"
        if self.auth_mode == "supabase":
            return "supabase"
        if self.supabase_url and self.supabase_publishable_key.get_secret_value().strip():
            return "supabase"
        return "local_token"

    def active_secrets(self) -> list[str]:
        """Return non-empty secret strings so log filters can redact them."""
        values: list[str] = []
        for s in (
            self.gemini_api_key.get_secret_value(),
            self.smtp_password.get_secret_value(),
            self.web_access_token.get_secret_value(),
            self.supabase_secret_key.get_secret_value(),
            self.supabase_publishable_key.get_secret_value(),
            os.environ.get("GEMINI_API_KEY", ""),
            os.environ.get("GOOGLE_API_KEY", ""),
            os.environ.get("SUPABASE_SECRET_KEY", ""),
            os.environ.get("DATABASE_URL", ""),
        ):
            if s and len(s) >= 8:
                values.append(s)
        return values


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance loaded from the dynamically located .env file."""
    env_path = resolve_env_file()
    settings = Settings(_env_file=env_path if env_path.exists() else None)
    settings.ensure_directories()
    return settings


def reset_settings_cache() -> None:
    """Clear settings cache (used in tests)."""
    get_settings.cache_clear()
