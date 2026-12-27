"""Free-tier Gemini API client with RPM/RPD quota enforcement, retries, and model fallback."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from collections import deque
from typing import Type, TypeVar

from google import genai
from google.genai import types
from pydantic import BaseModel

from ratewatch.config import Settings
from ratewatch.storage.factory import StorageBackend

logger = logging.getLogger("ratewatch.agent.llm")

T = TypeVar("T", bound=BaseModel)


class QuotaExhaustedError(RuntimeError):
    """Raised when the configured free-tier daily RPD guardrail has been reached."""


class LLMUnavailableError(RuntimeError):
    """Raised when all configured free-tier Gemini models fail."""


class AsyncSlidingWindowRateLimiter:
    """Enforces conservative RPM limits so free-tier requests stay smoothly under caps."""

    def __init__(self, max_calls_per_minute: int) -> None:
        self.max_calls = max(1, max_calls_per_minute)
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            while self._timestamps and now - self._timestamps[0] >= 60.5:
                self._timestamps.popleft()
            if len(self._timestamps) >= self.max_calls:
                sleep_for = 60.5 - (now - self._timestamps[0]) + random.uniform(0.1, 0.5)
                if sleep_for > 0:
                    logger.info("Free-tier RPM guardrail active; sleeping %.1fs", sleep_for)
                    await asyncio.sleep(sleep_for)
                now = time.monotonic()
                while self._timestamps and now - self._timestamps[0] >= 60.5:
                    self._timestamps.popleft()
            self._timestamps.append(time.monotonic())


class GeminiFreeClient:
    """Wrapper around official google-genai SDK supporting AQ. auth keys and free-tier quotas."""

    def __init__(self, settings: Settings, db: StorageBackend) -> None:
        self.settings = settings
        self.db = db
        self._rate_limiter = AsyncSlidingWindowRateLimiter(settings.gemini_max_rpm)
        self._client: genai.Client | None = None
        self._discovered_models: list[str] | None = None
        self._dead_models: set[str] = set()
        self._preferred_model: str | None = None

    def _get_client(self) -> genai.Client:
        if self._client is None:
            api_key = self.settings.gemini_api_key.get_secret_value().strip()
            if not api_key or api_key.startswith("REPLACE_WITH"):
                raise LLMUnavailableError(
                    "GEMINI_API_KEY is not configured. Add your free AI Studio key to .env."
                )
            self._client = genai.Client(api_key=api_key)
        return self._client

    def list_candidate_models(self) -> list[str]:
        """Return ordered free-tier model chain (last working -> primary -> fallbacks -> discovered)."""
        models: list[str] = []
        ordered_sources = (
            ([self._preferred_model] if self._preferred_model else [])
            + [self.settings.gemini_model, *self.settings.fallback_models_list]
            + (self._discovered_models or [])
        )
        for m in ordered_sources:
            m_clean = (m or "").strip()
            if m_clean and m_clean not in models and m_clean not in self._dead_models:
                models.append(m_clean)
        return models

    def discover_flash_models(self) -> list[str]:
        """Query the Gemini API for available Flash models (useful for diagnostics and auto-fallback)."""
        client = self._get_client()
        found: list[str] = []
        for m in client.models.list():
            name = (getattr(m, "name", "") or "").replace("models/", "")
            actions = getattr(m, "supported_actions", None) or []
            if "flash" in name.lower() and (not actions or "generateContent" in actions):
                # Exclude audio/image/tts/embedding-only specialized models
                if not any(
                    bad in name.lower()
                    for bad in ("tts", "image", "audio", "embedding", "live", "thinking-exp")
                ):
                    found.append(name)
        self._discovered_models = found
        return found

    async def generate_structured(
        self,
        *,
        system_instruction: str,
        user_prompt: str,
        response_schema: Type[T],
        temperature: float = 0.1,
    ) -> tuple[T, str]:
        """Generate a validated Pydantic response with free-tier rate limiting and fallback.

        Returns (parsed_model, model_name_used).
        """
        usage = self.db.get_today_api_usage()
        if usage["requests"] >= self.settings.gemini_max_rpd:
            raise QuotaExhaustedError(
                f"Daily free-tier guardrail reached ({usage['requests']}/{self.settings.gemini_max_rpd} requests today)."
            )

        client = self._get_client()
        models_to_try = self.list_candidate_models()
        last_error: Exception | None = None

        tried: set[str] = set()
        idx = 0
        while idx < len(models_to_try):
            model_name = models_to_try[idx]
            idx += 1
            if model_name in tried or model_name in self._dead_models:
                continue
            tried.add(model_name)

            for attempt in range(2):
                await self._rate_limiter.acquire()
                try:
                    response = await asyncio.to_thread(
                        client.models.generate_content,
                        model=model_name,
                        contents=user_prompt,
                        config=types.GenerateContentConfig(
                            system_instruction=system_instruction,
                            temperature=temperature,
                            response_mime_type="application/json",
                            response_schema=response_schema,
                        ),
                    )

                    meta = getattr(response, "usage_metadata", None)
                    in_tok = int(getattr(meta, "prompt_token_count", 0) or 0)
                    out_tok = int(getattr(meta, "candidates_token_count", 0) or 0)
                    self.db.increment_api_usage(in_tok, out_tok)
                    self._preferred_model = model_name

                    parsed = getattr(response, "parsed", None)
                    if isinstance(parsed, response_schema):
                        return parsed, model_name

                    raw_text = (getattr(response, "text", None) or "").strip()
                    if not raw_text:
                        raise ValueError(f"Empty JSON response from model {model_name}")
                    # Strip optional markdown json fences if a model adds them
                    if raw_text.startswith("```"):
                        raw_text = raw_text.strip("`")
                        if raw_text.lower().startswith("json"):
                            raw_text = raw_text[4:].strip()
                    obj = response_schema.model_validate(json.loads(raw_text))
                    return obj, model_name

                except Exception as exc:
                    last_error = exc
                    msg = str(exc).lower()
                    # Model not found / deprecated -> permanently skip in this session & discover live models once
                    if any(code in msg for code in ("404", "not found", "deprecated", "unsupported")):
                        logger.warning("Model %s unavailable (%s); caching as unavailable & trying fallback.", model_name, exc)
                        self._dead_models.add(model_name)
                        if self._discovered_models is None:
                            try:
                                discovered = await asyncio.to_thread(self.discover_flash_models)
                                for d in discovered:
                                    if d not in models_to_try and d not in self._dead_models:
                                        models_to_try.append(d)
                            except Exception:
                                pass
                        break
                    # Rate limit / transient server error -> short backoff, then rotate quickly to healthy fallback
                    if any(code in msg for code in ("429", "resource_exhausted", "503", "unavailable", "deadline")):
                        backoff = (2 ** attempt) * 2.5 + random.uniform(0.3, 1.2)
                        logger.warning(
                            "Transient Gemini error on %s (attempt %d/2): %s. Backing off %.1fs",
                            model_name,
                            attempt + 1,
                            exc,
                            backoff,
                        )
                        if attempt < 1:
                            await asyncio.sleep(backoff)
                            continue
                        break
                    # Non-retryable auth error -> fail fast
                    if any(code in msg for code in ("401", "403", "unauthenticated", "api_key_invalid")):
                        raise LLMUnavailableError(f"Gemini API authentication failed: {exc}") from exc
                    logger.warning("Gemini call failed on %s (attempt %d/2): %s", model_name, attempt + 1, exc)
                    if attempt < 1:
                        await asyncio.sleep(1.0)
                        continue
                    break

        raise LLMUnavailableError(f"All Gemini models failed. Last error: {last_error}") from last_error
