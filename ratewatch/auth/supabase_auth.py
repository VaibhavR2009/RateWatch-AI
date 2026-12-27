"""Supabase Auth HTTPS client (invite-only Email + Password login, token refresh, logout)."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

import httpx

logger = logging.getLogger("ratewatch.auth.supabase")


class AuthError(RuntimeError):
    """Raised when Supabase authentication fails (safe user-facing message)."""


@dataclass
class AuthSession:
    access_token: str
    refresh_token: str
    expires_at: float  # Unix timestamp (seconds)
    user_id: str
    email: str


class SupabaseAuthClient:
    """Pure-HTTPS client for Supabase GoTrue Auth (/auth/v1/*) over port 443."""

    def __init__(self, supabase_url: str, publishable_key: str, timeout: float = 15.0) -> None:
        self.base_url = supabase_url.strip().rstrip("/")
        self.publishable_key = publishable_key.strip()
        self.timeout = timeout
        if not self.base_url.startswith("https://"):
            raise ValueError("SUPABASE_URL must use https://")
        if not self.publishable_key:
            raise ValueError("SUPABASE_PUBLISHABLE_KEY is required for Supabase Auth.")

    def _headers(self, bearer_token: str | None = None) -> dict[str, str]:
        headers = {
            "apikey": self.publishable_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        elif self.publishable_key.startswith("eyJ") and self.publishable_key.count(".") == 2:
            # Legacy JWT anon key compatibility
            headers["Authorization"] = f"Bearer {self.publishable_key}"
        return headers

    def _parse_session(self, data: dict) -> AuthSession:
        access_token = str(data.get("access_token") or "")
        refresh_token = str(data.get("refresh_token") or "")
        if not access_token:
            raise AuthError("Supabase Auth did not return an access token.")
        expires_in = int(data.get("expires_in") or 3600)
        expires_at = float(data.get("expires_at") or (time.time() + expires_in))
        user = data.get("user") or {}
        user_id = str(user.get("id") or "")
        email = str(user.get("email") or "").strip().lower()
        return AuthSession(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            user_id=user_id,
            email=email,
        )

    def sign_in_with_password(self, email: str, password: str) -> AuthSession:
        """Authenticate an invited/existing office user via email + password."""
        url = f"{self.base_url}/auth/v1/token?grant_type=password"
        payload = {"email": email.strip().lower(), "password": password}
        try:
            with httpx.Client(verify=True, trust_env=True, timeout=self.timeout) as client:
                resp = client.post(url, headers=self._headers(), json=payload)
        except httpx.HTTPError as exc:
            logger.error("Supabase Auth network error during sign-in: %s", exc)
            raise AuthError("Unable to reach authentication service. Check network/proxy settings.") from exc

        if resp.status_code >= 400:
            try:
                err_body = resp.json()
                msg = err_body.get("error_description") or err_body.get("msg") or err_body.get("message") or ""
            except Exception:
                msg = ""
            logger.warning("Supabase sign-in rejected (HTTP %d): %s", resp.status_code, msg)
            raise AuthError("Invalid email or password (or email not yet confirmed).")

        return self._parse_session(resp.json())

    def refresh_session(self, refresh_token: str) -> AuthSession:
        """Refresh an expiring Supabase session transparently."""
        url = f"{self.base_url}/auth/v1/token?grant_type=refresh_token"
        try:
            with httpx.Client(verify=True, trust_env=True, timeout=self.timeout) as client:
                resp = client.post(url, headers=self._headers(), json={"refresh_token": refresh_token})
        except httpx.HTTPError as exc:
            raise AuthError("Failed to refresh session.") from exc

        if resp.status_code >= 400:
            raise AuthError("Session expired. Please sign in again.")
        return self._parse_session(resp.json())

    def get_user(self, access_token: str) -> Optional[dict]:
        """Validate a user JWT against Supabase Auth and return user info."""
        url = f"{self.base_url}/auth/v1/user"
        try:
            with httpx.Client(verify=True, trust_env=True, timeout=self.timeout) as client:
                resp = client.get(url, headers=self._headers(bearer_token=access_token))
            if resp.status_code == 200:
                return resp.json()
        except httpx.HTTPError:
            pass
        return None

    def sign_out(self, access_token: str) -> None:
        """Revoke the active Supabase Auth session server-side."""
        url = f"{self.base_url}/auth/v1/logout"
        try:
            with httpx.Client(verify=True, trust_env=True, timeout=self.timeout) as client:
                client.post(url, headers=self._headers(bearer_token=access_token))
        except httpx.HTTPError as exc:
            logger.debug("Supabase logout warning: %s", exc)
