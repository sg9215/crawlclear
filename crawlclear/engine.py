"""Verdict engine: resolve the effective RFC 9309 group for a product
token and produce evidence-cited ALLOWED / DISALLOWED verdicts per URL.

Group resolution (RFC 9309 2.2.1, implemented exactly):

1. a group's token matches when it is a case-insensitive prefix of the
   crawler's product token (so crawler GPTBot matches groups "gptbot"
   and "gpt");
2. ALL matching groups' rules are combined into one group, in file
   order (RFC 9309 Figure 2 - note that Google instead picks only the
   most specific group; see references/rfc9309-notes.md);
3. if no group matches, the "*" group applies;
4. if there is no "*" group either, no rules apply and everything is
   allowed (RFC 9309 2.2.1);
5. the /robots.txt URI itself is implicitly allowed (RFC 9309 2.2.2).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlsplit

from crawlclear.limits import MAX_URL_PATH, MAX_URLS_PER_RUN
from crawlclear.matcher import (
    normalize_path,
    pattern_octets,
    rule_matches,
)
from crawlclear.parser import Finding, Group, RobotsFile, _TOKEN_CHARS

VERDICT_ALLOWED = "ALLOWED"
VERDICT_DISALLOWED = "DISALLOWED"
VERDICT_ERROR = "ERROR"

RUN_CLEAR = "CLEAR"
RUN_BLOCKED = "BLOCKED"
RUN_ERROR = "ERROR"

_MATCH_EXPLICIT = "explicit-group"
_MATCH_MERGED = "merged-groups"
_MATCH_FALLBACK_STAR = "fallback-star"
_MATCH_NO_GROUP = "no-group"


@dataclass
class Winner:
    kind: str
    pattern_raw: str
    line: int
    raw: str
    octets: int
    tie_break_allow: bool = False


@dataclass
class UrlResult:
    url: str
    path: str
    verdict: str
    reason: str
    winner: Optional[Winner] = None
    findings: List[Finding] = field(default_factory=list)

    def as_dict(self):
        return {
            "url": self.url,
            "path": self.path,
            "verdict": self.verdict,
            "reason": self.reason,
            "winner": (None if self.winner is None else {
                "kind": self.winner.kind,
                "pattern": self.winner.pattern_raw,
                "line": self.winner.line,
                "raw": self.winner.raw,
                "octets": self.winner.octets,
                "tie_break_allow": self.winner.tie_break_allow,
            }),
            "findings": [f.as_dict() for f in self.findings],
        }


@dataclass
class EffectiveGroup:
    via: str                    # explicit | merged | fallback-star | no-group
    tokens: List[str]
    rules: List[object]
    crawl_delay: Optional[int] = None
    crawl_delay_conflict: bool = False


@dataclass
class Report:
    source: str
    ua_token: str
    effective_group: EffectiveGroup
    results: List[UrlResult]
    findings: List[Finding]
    robots: RobotsFile
    strict: bool = False

    @property
    def run_verdict(self) -> str:
        if any(r.verdict == VERDICT_ERROR for r in self.results):
            return RUN_ERROR
        if any(r.verdict == VERDICT_DISALLOWED for r in self.results):
            return RUN_BLOCKED
        return RUN_CLEAR

    @property
    def exit_code(self) -> int:
        if self.run_verdict == RUN_ERROR:
            return 2
        if self.run_verdict == RUN_BLOCKED:
            return 1
        if self.strict:
            high = [f for f in self.findings if f.severity == "high"]
            if high:
                return 1
        return 0

    def as_dict(self):
        eg = self.effective_group
        return {
            "schema": "crawlclear.report/v1",
            "tool": "crawlclear",
            "version": _version(),
            "run_verdict": self.run_verdict,
            "source": self.source,
            "user_agent": self.ua_token,
            "effective_group": {
                "via": eg.via,
                "tokens": eg.tokens,
                "rule_count": len(eg.rules),
                "crawl_delay": eg.crawl_delay,
                "crawl_delay_conflict": eg.crawl_delay_conflict,
            },
            "robots": {
                "byte_size": self.robots.byte_size,
                "line_count": self.robots.line_count,
                "groups": len(self.robots.groups),
                "rules_total": self.robots.rule_count,
                "sitemaps": self.robots.sitemaps,
                "truncated": self.robots.truncated,
            },
            "urls": [r.as_dict() for r in self.results],
            "findings": [f.as_dict() for f in self.findings],
        }


def _version() -> str:
    from crawlclear import __version__
    return __version__


def clean_ua(raw_ua: str) -> str:
    """Extract the crawler product token from a user-agent string.

    Per RFC 9309 2.2.1 Figure 1, the product token is the leading
    identifier run of the UA identification string. "GPTBot/1.1
    (+https://example.com/bot)" -> "GPTBot". Raises ValueError when the
    string does not start with a valid identifier (CC-025).
    """
    ua = (raw_ua or "").strip()
    token = ""
    for ch in ua:
        if ch in _TOKEN_CHARS:
            token += ch
        else:
            break
    if not token:
        raise ValueError(
            "user-agent product token must start with [A-Za-z_-] "
            "(RFC 9309 2.2.1); got a value outside that grammar")
    return token


def resolve_group(robots: RobotsFile, ua_token: str) -> EffectiveGroup:
    """Combine every group whose token is a case-insensitive prefix of
    ua_token (RFC 9309 2.2.1: "the matching groups' rules MUST be
    combined into one group"); fall back to "*" when nothing matches."""
    ua = ua_token.lower()
    matched = []
    star_groups = []
    for g in robots.groups:
        for t in g.tokens:
            if t != "*" and ua.startswith(t.lower()):
                matched.append(g)
                break
    if matched:
        via = _MATCH_MERGED if len(matched) > 1 else _MATCH_EXPLICIT
        rules: List[object] = []
        delays = []
        tokens = []
        for g in matched:
            tokens.extend(g.tokens)
            rules.extend(g.rules)
            if g.crawl_delay is not None:
                delays.append(g.crawl_delay)
        conflict = len(set(delays)) > 1
        delay = max(delays) if delays else None
        return EffectiveGroup(via=via, tokens=tokens, rules=rules,
                              crawl_delay=delay, crawl_delay_conflict=conflict)
    for g in robots.groups:
        if "*" in g.tokens:
            star_groups.append(g)
    if star_groups:
        # multiple "*" groups exist: RFC 9309 2.2.1 combines the rules of
        # every group matching the same token; "*" is no exception
        rules = []
        delays = []
        for g in star_groups:
            rules.extend(g.rules)
            if g.crawl_delay is not None:
                delays.append(g.crawl_delay)
        return EffectiveGroup(
            via=_MATCH_FALLBACK_STAR, tokens=["*"], rules=rules,
            crawl_delay=(max(delays) if delays else None),
            crawl_delay_conflict=len(set(delays)) > 1)
    return EffectiveGroup(via=_MATCH_NO_GROUP, tokens=[], rules=[])


def check_url(robots: RobotsFile, ua_token: str, url: str) -> UrlResult:
    """Produce an evidence-cited verdict for one URL under one product token."""
    findings: List[Finding] = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return UrlResult(url=url, path="", verdict=VERDICT_ERROR,
                         reason="URL cannot be parsed",
                         findings=[Finding("CC-015", "high",
                                           "URL cannot be parsed")])
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return UrlResult(url=url, path="", verdict=VERDICT_ERROR,
                         reason="URL must be an absolute http/https address",
                         findings=[Finding(
                             "CC-015", "high",
                             "URL must be absolute http/https with a host; "
                             f"got scheme={parts.scheme!r}")])
    if parts.username or parts.password:
        return UrlResult(url=url, path="", verdict=VERDICT_ERROR,
                         reason="URL with embedded credentials refused",
                         findings=[Finding(
                             "CC-015", "high",
                             "URLs with embedded userinfo are refused")])

    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query

    # /robots.txt is implicitly allowed (RFC 9309 2.2.2)
    if path == "/robots.txt" and not parts.query:
        return UrlResult(url=url, path=path, verdict=VERDICT_ALLOWED,
                         reason="the /robots.txt URI is implicitly allowed "
                                "(RFC 9309 2.2.2)")

    if _needs_encoding(path):
        findings.append(Finding(
            "CC-016", "low",
            "URL path contains characters that should be percent-encoded; "
            "crawlclear encoded them before comparison"))

    norm = normalize_path(path)
    if len(norm) > MAX_URL_PATH:
        return UrlResult(url=url, path=path, verdict=VERDICT_ERROR,
                         reason="URL path+query exceeds the 4096-octet cap",
                         findings=findings + [Finding(
                             "CC-018", "high",
                             "URL path+query exceeds 4096 octets")])

    group = resolve_group(robots, ua_token)

    winner: Optional[Winner] = None
    winner_score = -1
    tie_break = False
    for rule in group.rules:
        if not rule.pattern:
            continue
        if rule_matches(rule.pattern, norm):
            score = pattern_octets(rule.pattern)
            if score > winner_score:
                winner = Winner(kind=rule.kind, pattern_raw=rule.pattern_raw,
                                line=rule.line, raw=rule.raw, octets=score)
                winner_score = score
                tie_break = False
            elif score == winner_score and winner is not None:
                # RFC 9309 2.2.2: if allow and disallow are equivalent,
                # the allow rule SHOULD be used.
                if winner.kind == "disallow" and rule.kind == "allow":
                    winner = Winner(kind=rule.kind,
                                    pattern_raw=rule.pattern_raw,
                                    line=rule.line, raw=rule.raw,
                                    octets=score, tie_break_allow=True)
                    tie_break = True

    if winner is None:
        reason = {
            _MATCH_EXPLICIT: "no rule matched this path in the explicit group",
            _MATCH_MERGED: "no rule matched this path in the merged groups",
            _MATCH_FALLBACK_STAR: "no rule matched this path in the * fallback group",
            _MATCH_NO_GROUP: "no group matches this product token and no * "
                             "group exists; everything is allowed "
                             "(RFC 9309 2.2.1)",
        }[group.via]
        return UrlResult(url=url, path=path, verdict=VERDICT_ALLOWED,
                         reason=reason, findings=findings)

    if winner.kind == "allow":
        reason = f"allow rule wins at {winner.octets} octets"
        if tie_break:
            reason += "; allow preferred over an equivalent disallow " \
                      "(RFC 9309 2.2.2)"
        return UrlResult(url=url, path=path, verdict=VERDICT_ALLOWED,
                         reason=reason, winner=winner, findings=findings)
    return UrlResult(url=url, path=path, verdict=VERDICT_DISALLOWED,
                     reason=f"disallow rule wins at {winner.octets} octets",
                     winner=winner, findings=findings)


def run_check(robots: RobotsFile, ua_token: str, urls: List[str],
              source: str = "inline", strict: bool = False) -> Report:
    """Check a batch of URLs and assemble the full report."""
    if len(urls) > MAX_URLS_PER_RUN:
        urls = urls[:MAX_URLS_PER_RUN]
        robots.findings.append(Finding(
            "CC-015", "high",
            f"more than {MAX_URLS_PER_RUN} URLs requested; the run covers "
            f"the first {MAX_URLS_PER_RUN}"))
    results = [check_url(robots, ua_token, u) for u in urls]
    findings = list(robots.findings) + [f for r in results for f in r.findings]
    group = resolve_group(robots, ua_token)
    return Report(source=source, ua_token=ua_token, effective_group=group,
                  results=results, findings=findings, robots=robots,
                  strict=strict)


def _needs_encoding(path: str) -> bool:
    for ch in path:
        o = ord(ch)
        if o > 0x7E or o < 0x21:
            return True
        if ch in "\"<>\\^`{}|":
            return True
    return False
