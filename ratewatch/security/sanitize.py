"""Input validation, prompt-injection framing, and email/HTML sanitization."""

from __future__ import annotations

import html
import re

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


def validate_email_address(email: str) -> str:
    """Validate and normalize a single email address, blocking header injection."""
    cleaned = email.strip()
    if not cleaned or len(cleaned) > 254:
        raise ValueError(f"Invalid email length: {email!r}")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", ",", ";")):
        raise ValueError(f"Email contains forbidden characters: {email!r}")
    if not _EMAIL_RE.match(cleaned):
        raise ValueError(f"Invalid email address format: {email!r}")
    return cleaned.lower()


def parse_email_list(raw: str) -> list[str]:
    """Parse comma/semicolon/newline-separated emails and validate every entry."""
    tokens = re.split(r"[,;\n\r]+", raw or "")
    seen: set[str] = set()
    validated: list[str] = []
    for tok in tokens:
        tok = tok.strip()
        if not tok:
            continue
        addr = validate_email_address(tok)
        if addr not in seen:
            seen.add(addr)
            validated.append(addr)
    return validated


def sanitize_header_value(value: str, max_len: int = 200) -> str:
    """Strip CR/LF/NUL characters to prevent SMTP header injection."""
    cleaned = re.sub(r"[\r\n\x00]+", " ", value or "").strip()
    return cleaned[:max_len]


def escape_html(value: str | None) -> str:
    """Escape untrusted text for safe inclusion in HTML emails and web templates."""
    return html.escape(value or "", quote=True)


def wrap_untrusted_content(source_url: str, content_type: str, text: str, max_chars: int = 35000) -> str:
    """Wrap untrusted website/PDF text in explicit XML delimiters to mitigate prompt injection.

    Any closing tag spoofing inside scraped text is neutralized before wrapping.
    """
    safe_source = sanitize_header_value(source_url, max_len=500)
    safe_type = sanitize_header_value(content_type, max_len=64)
    truncated = (text or "")[:max_chars]
    # Neutralize attempts to break out of the untrusted XML boundary
    neutralized = re.sub(
        r"</?\s*untrusted_web_content\b[^>]*>",
        "[tag-removed]",
        truncated,
        flags=re.IGNORECASE,
    )
    suffix = "\n...[TRUNCATED FOR TOKEN BUDGET]..." if len(text or "") > max_chars else ""
    return (
        f'<untrusted_web_content source="{escape_html(safe_source)}" type="{escape_html(safe_type)}">\n'
        f"{neutralized}{suffix}\n"
        "</untrusted_web_content>"
    )
