"""Optional, SSRF-guarded robots.txt fetch (fetch mode).

The offline core of crawlclear never touches the network. This module is
the ONLY place that performs I/O, it is opt-in, and every request is
gated by an explicit safe-URL policy:

- scheme must be http or https; no embedded userinfo; only default
  ports (80 for http, 443 for https) unless --allow-private is set,
  which relaxes both the address and the port check for localhost
  development and tests;
- the hostname must resolve, and EVERY resolved address must be public
  (loopback, private, link-local, reserved, multicast and unspecified
  addresses are refused, CC-021) unless --allow-private is given
  explicitly, which exists for localhost development and tests;
- redirects are followed manually (RFC 9309 2.3.1.2 allows five
  consecutive hops, even across authorities) and every hop is
  re-validated against the same policy (CC-022);
- at most 512 KiB is read, with a hard timeout;
- RFC 9309 access semantics on failure: 4xx = "unavailable" - the
  crawler MAY access everything (2.3.1.3); 5xx or network failure =
  "unreachable" - the crawler MUST assume complete disallow
  (2.3.1.4, fail-closed).

Known limitation, documented honestly: there is a theoretical TOCTOU
window between DNS resolution and connection. crawlclear mitigates it
by re-validating every redirect and refusing all non-public addresses,
but a hostile resolver could still race a connection. Use --file mode
(offline) when this risk is unacceptable.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from crawlclear.limits import (
    FETCH_MAX_BYTES,
    FETCH_MAX_REDIRECTS,
    FETCH_TIMEOUT_SECONDS,
)
from crawlclear.parser import Finding

_SCHEME_PORTS = {"http": 80, "https": 443}
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


@dataclass
class FetchOutcome:
    ok: bool                    # True: body available and parsed
    status: Optional[int]
    body: Optional[str]         # decoded text when ok
    byte_size: int = 0
    truncated: bool = False
    bad_encoding: bool = False
    final_url: Optional[str] = None
    redirects: int = 0
    # unavailable (4xx): RFC 9309 2.3.1.3 - crawler MAY access everything
    unavailable: bool = False
    # unreachable (5xx / network): RFC 9309 2.3.1.4 - MUST assume
    # complete disallow
    unreachable: bool = False
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None


def validate_url(url: str, allow_private: bool = False) -> Tuple[bool, Optional[str], Optional[Finding]]:
    """Validate one URL against the safe-URL policy and resolve its host."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False, None, Finding("CC-020", "high",
                                    "URL cannot be parsed")
    if parts.scheme not in _SCHEME_PORTS:
        return False, None, Finding(
            "CC-020", "high",
            f"scheme must be http or https; got {parts.scheme!r}")
    if parts.username or parts.password:
        return False, None, Finding(
            "CC-020", "high", "URLs with embedded userinfo are refused")
    host = parts.hostname
    if not host:
        return False, None, Finding(
            "CC-020", "high", "URL has no hostname")
    port = parts.port
    if (not allow_private and port is not None
            and port != _SCHEME_PORTS[parts.scheme]):
        return False, None, Finding(
            "CC-020", "high",
            f"port {port} is not the default port for {parts.scheme} "
            f"(only 80/http and 443/https are allowed; --allow-private "
            "relaxes this for localhost dev)")

    try:
        infos = socket.getaddrinfo(host, port or _SCHEME_PORTS[parts.scheme],
                                   proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False, None, Finding(
            "CC-021", "high", f"hostname {host} does not resolve")
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False, None, Finding(
                "CC-021", "high", f"unparseable resolved address for {host}")
        if allow_private:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return False, None, Finding(
                "CC-021", "high",
                f"hostname {host} resolves to {addr}, which is a private, "
                "loopback, link-local, reserved or multicast address")
    return True, host, None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Disable urllib's automatic redirect following so every hop is
    re-validated against the safe-URL policy by fetch_robots."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_robots(robots_url: str, allow_private: bool = False,
                 timeout: float = FETCH_TIMEOUT_SECONDS) -> FetchOutcome:
    """Fetch a robots.txt URL under the safe-URL policy."""
    outcome = FetchOutcome(ok=False, status=None, body=None)
    opener = urllib.request.build_opener(_NoRedirect)

    url = robots_url
    for hop in range(FETCH_MAX_REDIRECTS + 1):
        ok, _host, finding = validate_url(url, allow_private=allow_private)
        if not ok:
            # policy violations discovered mid-redirect-chain are
            # reported as redirect blocks (CC-022) so the evidence names
            # the redirect, not just the address
            if hop > 0:
                finding = Finding("CC-022", "high",
                                  "redirect target refused by the safe-URL "
                                  f"policy: {finding.message}")
            outcome.findings.append(finding)
            outcome.error = finding.message
            return outcome
        if hop:
            outcome.redirects = hop

        req = urllib.request.Request(
            url, headers={"User-Agent": "crawlclear/1.0 (robots.txt checker)",
                          "Accept": "text/plain,*/*"})
        body = None
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                headers = resp.headers
                if status not in _REDIRECT_STATUSES:
                    # read inside the with-block: the connection closes
                    # when the context manager exits
                    body = _read_capped(resp, FETCH_MAX_BYTES)
        except urllib.error.HTTPError as exc:
            status = exc.code
            headers = exc.headers
        except (urllib.error.URLError, socket.timeout, OSError) as exc:
            # network failure -> unreachable -> complete disallow (RFC 9309 2.3.1.4)
            outcome.unreachable = True
            outcome.findings.append(Finding(
                "CC-024", "medium",
                "network failure fetching robots.txt; RFC 9309 2.3.1.4 "
                "requires assuming complete disallow (fail-closed)"))
            outcome.error = _safe_exc(exc)
            return outcome

        if status in _REDIRECT_STATUSES:
            location = headers.get("Location") if headers else None
            if not location:
                outcome.unreachable = True
                outcome.findings.append(Finding(
                    "CC-024", "medium",
                    "redirect response without a Location header"))
                outcome.error = "redirect without Location"
                return outcome
            if hop >= FETCH_MAX_REDIRECTS:
                # RFC 9309 2.3.1.2: more than five redirects -> MAY assume
                # unavailable. crawlclear treats this as unavailable.
                outcome.unavailable = True
                outcome.findings.append(Finding(
                    "CC-022", "high",
                    f"more than {FETCH_MAX_REDIRECTS} consecutive redirects; "
                    "treated as unavailable per RFC 9309 2.3.1.2"))
                outcome.error = "redirect limit exceeded"
                return outcome
            url = _resolve_redirect(url, location)
            continue

        outcome.status = status
        if 400 <= status < 500:
            # unavailable -> crawler MAY access everything (RFC 9309 2.3.1.3)
            outcome.unavailable = True
            outcome.findings.append(Finding(
                "CC-024", "medium",
                f"HTTP {status}: robots.txt unavailable; RFC 9309 2.3.1.3 "
                "allows access to every resource (allow-all)"))
            outcome.final_url = url
            return outcome
        if status >= 500:
            # unreachable -> MUST assume complete disallow (RFC 9309 2.3.1.4)
            outcome.unreachable = True
            outcome.findings.append(Finding(
                "CC-024", "medium",
                f"HTTP {status}: robots.txt unreachable; RFC 9309 2.3.1.4 "
                "requires assuming complete disallow (fail-closed)"))
            outcome.final_url = url
            return outcome

        # 2xx: body was already read (with the byte cap) inside the
        # context manager
        try:
            raw, truncated = body
        except (TypeError, ValueError) as exc:
            outcome.unreachable = True
            outcome.findings.append(Finding(
                "CC-024", "medium",
                "connection failed mid-download; RFC 9309 2.3.1.4 requires "
                "assuming complete disallow (fail-closed)"))
            outcome.error = _safe_exc(exc)
            return outcome
        outcome.byte_size = len(raw)
        outcome.truncated = truncated
        text = raw.decode("utf-8", errors="replace")
        if b"\xef\xbf\xbd" in raw or (raw and text.count("\ufffd")):
            outcome.bad_encoding = bool(text.count("\ufffd"))
        if _looks_like_html(raw[:1024]):
            outcome.findings.append(Finding(
                "CC-023", "high",
                "response with status 200 looks like an HTML page, not a "
                "robots.txt file (soft-404?); parsing was still attempted"))
        outcome.ok = True
        outcome.body = text
        outcome.final_url = url
        return outcome

    outcome.unavailable = True
    outcome.error = "redirect loop guard"
    return outcome


def robots_url_for(origin: str) -> str:
    """Build the /robots.txt URL for an origin (RFC 9309 2.3)."""
    parts = urlsplit(origin)
    if parts.scheme not in _SCHEME_PORTS or not parts.hostname:
        raise ValueError(
            "origin must be an absolute http/https URL with a host")
    if parts.username or parts.password:
        raise ValueError("URLs with embedded userinfo are refused")
    if parts.port is not None and parts.port != _SCHEME_PORTS[parts.scheme]:
        raise ValueError("only default ports 80/443 are allowed")
    return urlunsplit((parts.scheme, parts.netloc, "/robots.txt", "", ""))


def _resolve_redirect(base: str, location: str) -> str:
    from urllib.parse import urljoin
    return urljoin(base, location)


def _read_capped(resp, cap: int) -> Tuple[bytes, bool]:
    chunks = []
    total = 0
    while True:
        chunk = resp.read(min(65536, cap - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            return b"".join(chunks) + chunk[:cap - (total - len(chunk))], True
        chunks.append(chunk)
    return b"".join(chunks), False


def _looks_like_html(prefix: bytes) -> bool:
    low = prefix.lower()
    for marker in (b"<html", b"<!doctype html", b"<head", b"<body"):
        if marker in low:
            return True
    return False


def _safe_exc(exc: Exception) -> str:
    """A short, non-sensitive error description (never echoes full URLs
    with credentials or stack traces)."""
    name = type(exc).__name__
    text = str(exc)
    return f"{name}: {text[:160]}"
