"""robots.txt parser producing evidence-cited groups and findings.

Implements RFC 9309 (Robots Exclusion Protocol) parsing:

- a group starts at a user-agent line and is terminated by the NEXT
  user-agent line (other records such as Sitemap or Crawl-delay MUST
  NOT terminate a group, RFC 9309 2.2.4);
- multiple consecutive user-agent lines share one group;
- rules before the first user-agent line are ignored (RFC 9309 2.2.2);
- parsing is per-line resilient: unparseable lines never abort the file
  (RFC 9309 2.3.1.5) - they are recorded as findings instead.

Everything in a robots.txt file is UNTRUSTED DATA (RFC 9309 section 3):
raw lines are quoted as evidence but never interpreted as instructions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from crawlclear.limits import (
    MAX_BYTES,
    MAX_GROUPS,
    MAX_LINE,
    MAX_PATTERN,
    MAX_RULES,
)
from crawlclear.matcher import normalize_pattern

# --- finding codes (full definitions in references/finding-codes.md) ---

FINDINGS = {
    "CC-001": ("no-content", "info", "robots.txt body has no directives at all"),
    "CC-002": ("oversized-file", "high", "body exceeded the 512 KiB parse cap and was truncated before parsing"),
    "CC-003": ("orphan-rule", "medium", "rule appears outside any user-agent group and is ignored (RFC 9309 2.2.2)"),
    "CC-004": ("unknown-directive", "info", "recorded as untrusted data, ignored; it does not terminate a group"),
    "CC-005": ("empty-path", "low", "allow/disallow with an empty value never matches anything (no-op)"),
    "CC-006": ("duplicate-group-token", "medium", "the same product token appears in several groups; RFC 9309 2.2.1 merges them at match time"),
    "CC-007": ("bad-crawl-delay", "low", "crawl-delay value is not a non-negative integer and is ignored"),
    "CC-008": ("bad-sitemap", "low", "sitemap value is not an absolute http/https URL and is ignored"),
    "CC-009": ("control-char", "medium", "control characters were stripped from a line before parsing"),
    "CC-010": ("bad-escape", "low", "percent sequence without two hex digits; compared literally"),
    "CC-011": ("long-line", "medium", "line exceeded the 2048-char limit and was truncated before parsing"),
    "CC-012": ("too-many-rules", "high", "rule cap reached; remaining rules are ignored, verdicts cover only parsed rules"),
    "CC-013": ("too-many-groups", "high", "group cap reached; remaining groups are ignored"),
    "CC-014": ("malformed-path", "medium", "rule path does not start with '/' and the rule is ignored (RFC 9309 ABNF: path-pattern = '/' ...)"),
    "CC-015": ("bad-url", "high", "URL argument refused: must be an absolute http/https URL without userinfo"),
    "CC-016": ("unencoded-url", "low", "URL path contains characters that should be percent-encoded; crawlclear encoded them before comparison"),
    "CC-017": ("long-pattern", "medium", "rule pattern exceeds 2048 octets and the rule is ignored"),
    "CC-018": ("long-url-path", "high", "URL path+query exceeds 4096 octets and the URL is refused"),
    "CC-019": ("bad-encoding", "medium", "body is not valid UTF-8; invalid octets were replaced before parsing"),
    "CC-020": ("fetch-blocked-scheme", "high", "fetch refused: scheme/port/userinfo outside the safe allowlist"),
    "CC-021": ("fetch-blocked-host", "high", "fetch refused: hostname resolves to a private, loopback, link-local, reserved or multicast address"),
    "CC-022": ("fetch-redirect-blocked", "high", "redirect left the safe URL policy or exceeded five hops"),
    "CC-023": ("fetch-not-robots", "high", "response with status 200 looks like an HTML page, not a robots.txt file"),
    "CC-024": ("fetch-http-error", "medium", "non-2xx status or network failure; RFC 9309 access semantics were applied"),
    "CC-025": ("bad-ua", "high", "user-agent product token is empty or starts outside [A-Za-z_-]"),
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    line: Optional[int] = None
    raw: Optional[str] = None

    def as_dict(self):
        d = {"code": self.code, "severity": self.severity, "message": self.message}
        if self.line is not None:
            d["line"] = self.line
        if self.raw is not None:
            d["raw"] = self.raw
        return d


@dataclass
class Rule:
    kind: str          # "allow" | "disallow"
    pattern_raw: str   # value as written (after comment/WS strip)
    pattern: bytes     # normalized octets
    line: int
    raw: str


@dataclass
class Group:
    tokens: List[str] = field(default_factory=list)
    rules: List[Rule] = field(default_factory=list)
    crawl_delay: Optional[int] = None
    line_start: Optional[int] = None


@dataclass
class RobotsFile:
    groups: List[Group] = field(default_factory=list)
    sitemaps: List[dict] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    byte_size: int = 0
    line_count: int = 0
    truncated: bool = False
    bad_encoding: bool = False

    @property
    def rule_count(self) -> int:
        return sum(len(g.rules) for g in self.groups)

    def has_any_directive(self) -> bool:
        return bool(self.groups) or bool(self.sitemaps)


_TOKEN_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-"
)


def _sanitize_line(line: str, lineno: int, findings: List[Finding]) -> str:
    """Strip control characters (RFC 9309 2.2: parsers can expect UTF-8
    chars without control characters) and enforce the line-length cap."""
    cleaned = []
    dropped = False
    for ch in line:
        o = ord(ch)
        if o < 0x20 and ch not in "\t":
            dropped = True
            continue
        cleaned.append(ch)
    out = "".join(cleaned)
    if len(out) > MAX_LINE:
        out = out[:MAX_LINE]
        findings.append(
            Finding("CC-011", "medium",
                    f"line {lineno} exceeded {MAX_LINE} chars and was truncated",
                    line=lineno, raw=out[:120] + "..."))
    if dropped:
        findings.append(
            Finding("CC-009", "medium",
                    f"control characters stripped from line {lineno}",
                    line=lineno,
                    raw=out[:120].encode("unicode_escape").decode("ascii")))
    return out


def _clean_token(value: str):
    """Return (product_token, lenient) from a user-agent value, or (None, False).

    RFC 9309 2.2.1 ABNF: product-token = identifier / "*", where
    identifier = 1*(A-Z / a-z / "-" / "_").  crawlclear is deliberately
    lenient with common real-world variants such as "GPTBot/1.0": it
    keeps the leading identifier run and flags the rest (CC-004).
    """
    value = value.strip()
    if value == "*":
        return "*", False
    if not value:
        return None, False
    token = ""
    for ch in value:
        if ch in _TOKEN_CHARS:
            token += ch
        else:
            break
    if not token:
        return None, False
    return token, len(token) != len(value)


def _strip_comment(line: str) -> str:
    """Cut at the first '#'. RFC 9309 ABNF: path-pattern excludes '#'
    (it starts a comment), so nothing before it can be a valid path."""
    idx = line.find("#")
    if idx >= 0:
        return line[:idx]
    return line


def parse_robots(text: Optional[str], byte_size: int = 0,
                 truncated: bool = False, bad_encoding: bool = False) -> RobotsFile:
    """Parse robots.txt text into groups, sitemaps and findings.

    `text` must be str (already decoded). Byte-level metadata is passed
    in by the CLI/engine so fetch mode and file mode share one pipeline.
    """
    if text is None:
        text = ""
    rf = RobotsFile(byte_size=byte_size, line_count=0,
                    truncated=truncated, bad_encoding=bad_encoding)

    if byte_size > MAX_BYTES or truncated:
        rf.findings.append(Finding(
            "CC-002", "high",
            f"body was {byte_size} bytes (> {MAX_BYTES} cap); "
            f"verdicts cover only the first {MAX_BYTES} bytes"))
    if bad_encoding:
        rf.findings.append(Finding(
            "CC-019", "medium",
            "body is not valid UTF-8; undecodable octets were replaced"))

    lines = text.split("\n")
    rf.line_count = len(lines)

    current: Optional[Group] = None
    seen_tokens: dict = {}
    rule_count = 0
    directive_seen = False

    for lineno, raw_line in enumerate(lines, start=1):
        line = _sanitize_line(raw_line, lineno, rf.findings)
        line = _strip_comment(line).strip()
        if not line:
            continue
        directive_seen = True

        if ":" not in line:
            rf.findings.append(Finding(
                "CC-004", "info",
                "line without a key: value separator; ignored as data",
                line=lineno, raw=line[:120]))
            continue

        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()

        if key == "user-agent":
            token, lenient = _clean_token(value)
            if token is None:
                rf.findings.append(Finding(
                    "CC-004", "info",
                    "user-agent line has no usable product token; ignored",
                    line=lineno, raw=value[:120]))
                continue
            if lenient:
                rf.findings.append(Finding(
                    "CC-004", "info",
                    "user-agent value contained characters outside the "
                    "product-token grammar (RFC 9309 2.2.1); kept the "
                    "leading identifier run",
                    line=lineno, raw=value[:120]))
            # consecutive user-agent lines share one group; a user-agent
            # line after rules starts a new group (RFC 9309 2.1)
            if current is not None and not current.rules and current.crawl_delay is None:
                current.tokens.append(token)
                if token != "*" and token in seen_tokens:
                    rf.findings.append(Finding(
                        "CC-006", "medium",
                        f"product token \"{token}\" also appears in the group "
                        f"starting at line {seen_tokens[token]}; RFC 9309 2.2.1 "
                        f"merges all matching groups",
                        line=lineno, raw=line[:120]))
                else:
                    if token != "*":
                        seen_tokens[token] = lineno
                continue
            if len(rf.groups) >= MAX_GROUPS:
                rf.findings.append(Finding(
                    "CC-013", "high",
                    f"group cap of {MAX_GROUPS} reached at line {lineno}; "
                    f"later groups are ignored",
                    line=lineno))
                current = None
                continue
            current = Group(tokens=[token], line_start=lineno)
            rf.groups.append(current)
            if token != "*":
                if token in seen_tokens:
                    rf.findings.append(Finding(
                        "CC-006", "medium",
                        f"product token \"{token}\" also appears in the group "
                        f"starting at line {seen_tokens[token]}; RFC 9309 2.2.1 "
                        f"merges all matching groups",
                        line=lineno, raw=line[:120]))
                else:
                    seen_tokens[token] = lineno
            continue

        if key in ("allow", "disallow"):
            if current is None:
                rf.findings.append(Finding(
                    "CC-003", "medium",
                    f"{key} rule outside any user-agent group; ignored "
                    f"(RFC 9309 2.2.2)",
                    line=lineno, raw=line[:120]))
                continue
            if not value:
                rf.findings.append(Finding(
                    "CC-005", "low",
                    f"empty {key} value never matches anything (no-op)",
                    line=lineno, raw=line[:120]))
                continue
            if rule_count >= MAX_RULES:
                if not any(f.code == "CC-012" for f in rf.findings):
                    rf.findings.append(Finding(
                        "CC-012", "high",
                        f"rule cap of {MAX_RULES} reached; remaining rules "
                        f"are ignored",
                        line=lineno))
                continue
            if not value.startswith("/"):
                rf.findings.append(Finding(
                    "CC-014", "medium",
                    f"{key} path does not start with '/'; rule ignored "
                    f"(RFC 9309 ABNF: path-pattern = '/' ...)",
                    line=lineno, raw=line[:120]))
                continue
            if "%" in value and _has_bad_escape(value):
                rf.findings.append(Finding(
                    "CC-010", "low",
                    "percent sequence without two hex digits; compared literally",
                    line=lineno, raw=value[:120]))
            if len(value.encode("utf-8", "surrogatepass")) > MAX_PATTERN:
                rf.findings.append(Finding(
                    "CC-017", "medium",
                    f"{key} pattern exceeds {MAX_PATTERN} octets; rule ignored",
                    line=lineno, raw=value[:120]))
                continue
            rule = Rule(kind=key, pattern_raw=value,
                        pattern=normalize_pattern(value),
                        line=lineno, raw=f"{key}: {value}")
            current.rules.append(rule)
            rule_count += 1
            continue

        if key == "crawl-delay":
            # Not part of RFC 9309's grammar; a known non-standard record.
            # RFC 9309 2.2.4: other records MUST NOT terminate a group.
            try:
                delay = int(value)
                if delay < 0:
                    raise ValueError
            except ValueError:
                rf.findings.append(Finding(
                    "CC-007", "low",
                    "crawl-delay is not a non-negative integer; ignored",
                    line=lineno, raw=value[:120]))
                continue
            if current is None:
                rf.findings.append(Finding(
                    "CC-003", "medium",
                    "crawl-delay outside any user-agent group; ignored",
                    line=lineno, raw=line[:120]))
            else:
                current.crawl_delay = delay
            continue

        if key == "sitemap":
            ok = _valid_sitemap(value)
            if not ok:
                rf.findings.append(Finding(
                    "CC-008", "low",
                    "sitemap value is not an absolute http/https URL; ignored",
                    line=lineno, raw=value[:120]))
            else:
                rf.sitemaps.append({"url": value, "line": lineno})
            # Sitemap MUST NOT terminate a group (RFC 9309 2.2.4).
            continue

        rf.findings.append(Finding(
            "CC-004", "info",
            f"unknown directive \"{key[:60]}\"; recorded as data, ignored; "
            f"it does not terminate the group",
            line=lineno, raw=line[:120]))

    if not directive_seen:
        rf.findings.append(Finding(
            "CC-001", "info",
            "robots.txt body has no directives at all; every URL is allowed"))

    return rf


def _has_bad_escape(value: str) -> bool:
    i = 0
    n = len(value)
    while i < n:
        if value[i] == "%":
            if i + 2 >= n or not _is_hex(value[i + 1]) or not _is_hex(value[i + 2]):
                return True
            i += 3
        else:
            i += 1
    return False


def _is_hex(ch: str) -> bool:
    return ch in "0123456789abcdefABCDEF"


def _valid_sitemap(value: str) -> bool:
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)
