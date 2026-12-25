"""SSRF protection, URL validation, DNS IP filtering, and domain-scope enforcement."""

from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urljoin, urlparse, urlunparse

import tldextract

# Offline-only TLD extractor: NEVER makes unexpected network calls on restricted office VMs.
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
}

_BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".intranet",
    ".corp",
    ".lan",
    ".home",
    ".arpa",
)

_ALLOWED_PORTS = {80, 443}


class SecurityError(ValueError):
    """Raised when a URL or network target violates SSRF or domain security policy."""


def _is_ip_globally_routable(ip_str: str) -> bool:
    """Return True strictly if an IP address is public/globally routable."""
    ip = ipaddress.ip_address(ip_str)
    # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:169.254.169.254
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False
    # Explicitly block CGNAT 100.64.0.0/10 (sometimes used in corporate/cloud internals)
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return False
    return True


def _proxy_configured() -> bool:
    return bool(
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
    )


def get_registrable_domain(hostname: str) -> str:
    """Return the registrable domain (e.g. 'mt.gov', 'mo.gov', 'fwciga.org')."""
    host = hostname.strip().lower().rstrip(".")
    ext = _TLD_EXTRACT(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def normalize_url(url: str) -> str:
    """Strip fragments and normalize scheme/host casing cleanly."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    netloc = hostname
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        netloc = f"{hostname}:{port}"
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


def validate_url_security(
    url: str,
    *,
    require_https: bool = True,
    resolve_dns: bool = True,
) -> str:
    """Validate URL syntax, scheme, port, hostname, and resolved IP addresses against SSRF.

    Returns the normalized safe URL or raises SecurityError.
    """
    if not url or not isinstance(url, str):
        raise SecurityError("URL must be a non-empty string.")
    if len(url) > 2048:
        raise SecurityError("URL exceeds maximum allowed length (2048 chars).")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise SecurityError("URL contains forbidden control characters.")

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    allowed_schemes = {"https"} if require_https else {"https", "http"}
    if scheme not in allowed_schemes:
        raise SecurityError(
            f"Disallowed URL scheme {scheme!r}. Allowed: {', '.join(sorted(allowed_schemes))}."
        )

    if parsed.username or parsed.password:
        raise SecurityError("URLs with embedded credentials are forbidden.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SecurityError("URL must contain a valid hostname.")

    port = parsed.port or (443 if scheme == "https" else 80)
    if port not in _ALLOWED_PORTS:
        raise SecurityError(f"Disallowed port {port}; only ports 80 and 443 are permitted.")

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        raise SecurityError(f"Blocked internal/reserved hostname: {hostname!r}.")

    # Block raw IP literals if they are non-public (and discourage raw IPs in general)
    try:
        ipaddress.ip_address(hostname)
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        raise SecurityError("Direct IP address URLs are not permitted; use an official domain name.")

    # Require a valid public TLD (prevents single-label corporate intranet names like https://hr-portal/)
    ext = _TLD_EXTRACT(hostname)
    if not ext.domain or not ext.suffix:
        raise SecurityError(f"Hostname {hostname!r} does not have a valid public domain suffix.")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            if _proxy_configured():
                # Behind corporate proxy, direct local DNS lookup may fail intentionally;
                # host has already passed public-TLD & blocklist checks.
                return normalize_url(url)
            raise SecurityError(f"DNS resolution failed for {hostname!r}: {exc}") from exc

        if not infos:
            raise SecurityError(f"DNS returned no addresses for {hostname!r}.")

        for info in infos:
            ip_addr = info[4][0]
            if not _is_ip_globally_routable(ip_addr):
                raise SecurityError(
                    f"SSRF blocked: {hostname!r} resolved to non-public IP address {ip_addr}."
                )

    return normalize_url(url)


def is_url_in_scope(
    candidate_url: str,
    root_url: str,
    *,
    allow_same_registrable_domain: bool = True,
    extra_allowed_domains: set[str] | None = None,
) -> bool:
    """Check whether a link discovered during navigation stays inside the monitored site's trust boundary."""
    root_host = (urlparse(root_url).hostname or "").lower().rstrip(".")
    cand_host = (urlparse(candidate_url).hostname or "").lower().rstrip(".")
    if not root_host or not cand_host:
        return False

    if cand_host == root_host or cand_host.endswith(f".{root_host}"):
        return True

    if extra_allowed_domains:
        for allowed in extra_allowed_domains:
            if cand_host == allowed or cand_host.endswith(f".{allowed}"):
                return True

    if allow_same_registrable_domain:
        root_reg = get_registrable_domain(root_host)
        cand_reg = get_registrable_domain(cand_host)
        # Guard against multi-tenant shared hosting suffixes where sharing registrable domain is unsafe
        shared_hosting = {
            "amazonaws.com",
            "azurewebsites.net",
            "cloudfront.net",
            "github.io",
            "googleapis.com",
            "googleusercontent.com",
            "herokuapp.com",
            "netlify.app",
            "pages.dev",
            "vercel.app",
            "wordpress.com",
        }
        if root_reg not in shared_hosting and cand_reg == root_reg:
            return True

    return False


def resolve_and_validate_link(
    base_url: str,
    href: str,
    root_url: str,
    *,
    require_https: bool = True,
    allow_same_registrable_domain: bool = True,
    extra_allowed_domains: set[str] | None = None,
    resolve_dns: bool = False,
) -> str | None:
    """Resolve a relative/absolute href and return normalized URL ONLY if safe & in scope."""
    if not href:
        return None
    href_clean = href.strip()
    if href_clean.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    joined = urljoin(base_url, href_clean)
    try:
        validated = validate_url_security(
            joined,
            require_https=require_https,
            resolve_dns=resolve_dns,
        )
    except SecurityError:
        return None

    if not is_url_in_scope(
        validated,
        root_url,
        allow_same_registrable_domain=allow_same_registrable_domain,
        extra_allowed_domains=extra_allowed_domains,
    ):
        return None
    return validated
