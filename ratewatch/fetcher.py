"""SSRF-protected web & PDF fetcher with lossless HTML table extraction and fingerprinting."""

from __future__ import annotations

import hashlib
import io
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup, Comment, Tag
from pypdf import PdfReader

from ratewatch.config import Settings
from ratewatch.security.net import (
    SecurityError,
    is_url_in_scope,
    resolve_and_validate_link,
    validate_url_security,
)

logger = logging.getLogger("ratewatch.fetcher")

# Keywords used to rank links so the navigation agent immediately sees rate/schedule links.
_HIGH_VALUE_LINK_KEYWORDS = (
    "assessment",
    "surcharge",
    "rate",
    "rates",
    "bulletin",
    "notice",
    "order",
    "schedule",
    "history",
    "historical",
    "archive",
    "fiscal",
    "sif",
    "second injury",
    "subsequent injury",
    "guaranty",
    "insurer",
    "compliance",
    "employer",
    "board",
    "meeting",
    "press",
    "news",
    "announcement",
    "memo",
    "circular",
    "fee",
    "levy",
    "tax",
    "fund",
    "2024",
    "2025",
    "2026",
    "2027",
    "2028",
    ".pdf",
)


@dataclass
class ExtractedLink:
    url: str
    text: str
    is_pdf: bool = False
    relevance_score: int = 0


@dataclass
class FetchedDocument:
    url: str
    final_url: str
    content_type: str
    title: str
    text: str
    links: list[ExtractedLink] = field(default_factory=list)
    content_hash: str = ""
    byte_length: int = 0
    is_pdf: bool = False


def _table_to_markdown(table: Tag) -> str:
    """Convert an HTML table into a clean Markdown table preserving headers and values."""
    rows: list[list[str]] = []
    for tr in table.find_all("tr"):
        cells = tr.find_all(["th", "td"])
        if not cells:
            continue
        row_text = [re.sub(r"\s+", " ", c.get_text(" ", strip=True)) for c in cells]
        if any(row_text):
            rows.append(row_text)
    if not rows:
        return ""

    max_cols = max(len(r) for r in rows)
    normalized = [r + [""] * (max_cols - len(r)) for r in rows]

    lines = [
        "| " + " | ".join(cell.replace("|", "\\|") for cell in normalized[0]) + " |",
        "| " + " | ".join(["---"] * max_cols) + " |",
    ]
    for r in normalized[1:]:
        lines.append("| " + " | ".join(cell.replace("|", "\\|") for cell in r) + " |")
    return "\n" + "\n".join(lines) + "\n"


def normalize_text_for_hash(text: str, links: list[ExtractedLink]) -> str:
    """Build a stable representation for SHA-256 change detection.

    Includes both normalized page text AND high-value in-scope links so newly added
    PDF bulletins/notices immediately trigger change detection.
    """
    collapsed = re.sub(r"\s+", " ", (text or "")).strip()
    # Strip volatile lines like copyright year footers or cache timestamps if isolated
    collapsed = re.sub(r"\bPage generated (?:on|at) [^|.\n]{4,40}", "", collapsed, flags=re.IGNORECASE)
    relevant_links = sorted(
        {
            f"{lnk.url}|{re.sub(r'\s+', ' ', lnk.text).strip().lower()}"
            for lnk in links
            if lnk.relevance_score > 0 or lnk.is_pdf
        }
    )
    combined = collapsed + "\n---LINKS---\n" + "\n".join(relevant_links)
    return hashlib.sha256(combined.encode("utf-8", errors="replace")).hexdigest()


def extract_html_document(
    html_text: str,
    final_url: str,
    root_url: str,
    *,
    require_https: bool = True,
    allow_same_registrable_domain: bool = True,
    extra_allowed_domains: set[str] | None = None,
) -> FetchedDocument:
    """Parse HTML into clean structured text (preserving tables) and ranked in-scope links."""
    soup = BeautifulSoup(html_text, "html.parser")

    title = ""
    if soup.title and soup.title.string:
        title = re.sub(r"\s+", " ", soup.title.string).strip()

    # Remove non-content elements and HTML comments (helps prevent hidden prompt injections too!)
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        comment.extract()
    for tag_name in ("script", "style", "noscript", "svg", "iframe", "template"):
        for tag in soup.find_all(tag_name):
            tag.decompose()
    # Remove explicitly hidden elements (common hiding spot for prompt-injection text)
    for hidden in soup.find_all(attrs={"aria-hidden": "true"}):
        hidden.decompose()
    for hidden_style in soup.find_all(
        style=re.compile(r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE)
    ):
        hidden_style.decompose()

    # Extract and score in-scope links BEFORE stripping nav/footer so sub-pages in menus remain discoverable
    seen_links: dict[str, ExtractedLink] = {}
    for a in soup.find_all("a", href=True):
        href = str(a.get("href", "")).strip()
        resolved = resolve_and_validate_link(
            final_url,
            href,
            root_url,
            require_https=require_https,
            allow_same_registrable_domain=allow_same_registrable_domain,
            extra_allowed_domains=extra_allowed_domains,
            resolve_dns=False,
        )
        if not resolved or resolved == final_url:
            continue
        anchor_text = re.sub(r"\s+", " ", a.get_text(" ", strip=True))[:160]
        haystack = f"{anchor_text} {resolved}".lower()
        is_pdf = resolved.lower().endswith(".pdf") or ".pdf?" in resolved.lower() or "pdf" in anchor_text.lower()
        score = sum(2 if kw in haystack else 0 for kw in _HIGH_VALUE_LINK_KEYWORDS)
        if is_pdf:
            score += 3
        if resolved not in seen_links or score > seen_links[resolved].relevance_score:
            seen_links[resolved] = ExtractedLink(
                url=resolved,
                text=anchor_text or resolved,
                is_pdf=is_pdf,
                relevance_score=score,
            )

    links = sorted(seen_links.values(), key=lambda x: (-x.relevance_score, x.url))

    # Replace <table> tags with Markdown tables inline so context + headers stay intact
    for table in soup.find_all("table"):
        md_table = _table_to_markdown(table)
        table.replace_with(soup.new_string(f"\n{md_table}\n"))

    # Prefer <main> or <article> when rich, otherwise fall back to <body>
    main_container = soup.find("main") or soup.find(attrs={"role": "main"}) or soup.find("article")
    if main_container and len(main_container.get_text(" ", strip=True)) >= 250:
        target = main_container
    else:
        target = soup.body or soup

    raw_lines = [line.strip() for line in target.get_text("\n").splitlines()]
    cleaned_lines: list[str] = []
    for line in raw_lines:
        if not line:
            continue
        if cleaned_lines and cleaned_lines[-1] == line:
            continue
        cleaned_lines.append(line)

    extracted_text = "\n".join(cleaned_lines)
    content_hash = normalize_text_for_hash(extracted_text, links)

    return FetchedDocument(
        url=final_url,
        final_url=final_url,
        content_type="text/html",
        title=title,
        text=extracted_text,
        links=links,
        content_hash=content_hash,
        byte_length=len(html_text.encode("utf-8", errors="replace")),
        is_pdf=False,
    )


def extract_pdf_document(raw_bytes: bytes, final_url: str, max_pages: int = 25) -> FetchedDocument:
    """Safely extract text from a PDF document using pypdf."""
    reader = PdfReader(io.BytesIO(raw_bytes))
    page_texts: list[str] = []
    total_pages = len(reader.pages)
    for idx, page in enumerate(reader.pages[:max_pages], start=1):
        try:
            txt = (page.extract_text() or "").strip()
        except Exception as exc:
            logger.warning("PDF page %d extraction warning for %s: %s", idx, final_url, exc)
            txt = ""
        if txt:
            page_texts.append(f"--- Page {idx} of {total_pages} ---\n{txt}")

    full_text = "\n\n".join(page_texts)
    if total_pages > max_pages:
        full_text += f"\n\n[Truncated after {max_pages} of {total_pages} pages]"

    title = ""
    try:
        if reader.metadata and reader.metadata.title:
            title = str(reader.metadata.title).strip()
    except Exception:
        pass

    content_hash = normalize_text_for_hash(full_text, [])
    return FetchedDocument(
        url=final_url,
        final_url=final_url,
        content_type="application/pdf",
        title=title or final_url.rsplit("/", 1)[-1],
        text=full_text,
        links=[],
        content_hash=content_hash,
        byte_length=len(raw_bytes),
        is_pdf=True,
    )


class SafeWebFetcher:
    """Async HTTP fetcher with strict SSRF checks, redirect re-validation, and byte caps."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "SafeWebFetcher":
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            verify=True,
            trust_env=True,  # Honors corporate HTTPS_PROXY / SSL_CERT_FILE automatically
            timeout=httpx.Timeout(self.settings.http_timeout_seconds),
            headers={
                "User-Agent": self.settings.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/pdf;q=0.9,*/*;q=0.5",
                "Accept-Language": "en-US,en;q=0.9",
            },
        )
        return self

    async def __aexit__(self, *args) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def fetch(
        self,
        url: str,
        *,
        root_url: str,
        expect_pdf: bool = False,
    ) -> FetchedDocument:
        """Fetch an HTML page or PDF safely after validating SSRF and scope on every redirect hop."""
        if self._client is None:
            raise RuntimeError("SafeWebFetcher must be used as an async context manager.")

        current_url = validate_url_security(
            url,
            require_https=self.settings.require_https,
            resolve_dns=True,
        )
        if not is_url_in_scope(
            current_url,
            root_url,
            allow_same_registrable_domain=self.settings.allow_same_registrable_domain,
            extra_allowed_domains=self.settings.extra_allowed_domains_set,
        ):
            raise SecurityError(
                f"Blocked out-of-scope URL {current_url!r} (outside trust scope of {root_url!r})."
            )

        for hop in range(self.settings.max_redirects + 1):
            async with self._client.stream("GET", current_url) as resp:
                # Handle HTTP redirects manually so every target is SSRF & scope re-checked!
                if resp.status_code in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("location")
                    if not location:
                        raise httpx.HTTPStatusError(
                            f"Redirect {resp.status_code} missing Location header",
                            request=resp.request,
                            response=resp,
                        )
                    if hop >= self.settings.max_redirects:
                        raise SecurityError(f"Exceeded max redirects ({self.settings.max_redirects}) for {url}")

                    next_url = urljoin(current_url, location.strip())
                    next_url = validate_url_security(
                        next_url,
                        require_https=self.settings.require_https,
                        resolve_dns=True,
                    )
                    if not is_url_in_scope(
                        next_url,
                        root_url,
                        allow_same_registrable_domain=self.settings.allow_same_registrable_domain,
                        extra_allowed_domains=self.settings.extra_allowed_domains_set,
                    ):
                        raise SecurityError(
                            f"Blocked out-of-scope redirect from {current_url!r} to {next_url!r}."
                        )
                    current_url = next_url
                    continue

                resp.raise_for_status()
                raw_ct = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                is_pdf = (
                    expect_pdf
                    or raw_ct == "application/pdf"
                    or current_url.lower().endswith(".pdf")
                    or ".pdf?" in current_url.lower()
                )
                max_bytes = self.settings.max_pdf_bytes if is_pdf else self.settings.max_html_bytes

                content_len_hdr = resp.headers.get("content-length")
                if content_len_hdr and content_len_hdr.isdigit() and int(content_len_hdr) > max_bytes:
                    raise SecurityError(
                        f"Response from {current_url} exceeds max allowed size ({max_bytes} bytes)."
                    )

                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise SecurityError(
                            f"Streaming response from {current_url} exceeded max size ({max_bytes} bytes)."
                        )
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)

                # Inspect magic bytes too in case server sends application/octet-stream for a PDF
                if raw_bytes.startswith(b"%PDF-"):
                    is_pdf = True

                if is_pdf:
                    return extract_pdf_document(raw_bytes, current_url)

                if raw_ct and not (
                    raw_ct.startswith("text/")
                    or raw_ct in {"application/xhtml+xml", "application/xml", "application/json"}
                ):
                    raise SecurityError(
                        f"Unsupported MIME type {raw_ct!r} from {current_url} (only HTML/text/PDF allowed)."
                    )

                encoding = resp.encoding or "utf-8"
                html_text = raw_bytes.decode(encoding, errors="replace")
                return extract_html_document(
                    html_text,
                    final_url=current_url,
                    root_url=root_url,
                    require_https=self.settings.require_https,
                    allow_same_registrable_domain=self.settings.allow_same_registrable_domain,
                    extra_allowed_domains=self.settings.extra_allowed_domains_set,
                )

        raise SecurityError(f"Failed to fetch {url} within redirect limits.")

    async def compute_tracked_fingerprint(self, root_url: str, tracked_urls: list[str]) -> tuple[str, list[FetchedDocument]]:
        """Fetch tracked URLs and compute a combined SHA-256 fingerprint for zero-LLM change checks."""
        urls = list(dict.fromkeys([root_url, *tracked_urls]))[:6]
        docs: list[FetchedDocument] = []
        hasher = hashlib.sha256()
        for u in urls:
            try:
                doc = await self.fetch(u, root_url=root_url)
                docs.append(doc)
                hasher.update(f"{doc.final_url}:{doc.content_hash}\n".encode("utf-8"))
            except Exception as exc:
                logger.warning("Tracked URL %s failed during fingerprint check: %s", u, exc)
                hasher.update(f"{u}:ERROR:{type(exc).__name__}\n".encode("utf-8"))
        return hasher.hexdigest(), docs
