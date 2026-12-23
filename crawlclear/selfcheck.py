"""Built-in self-check: replays RFC 9309's own examples and the security
boundaries against the engine. CI runs this after pytest.

Exit codes: 0 = all assertions passed, 1 = at least one failed.
"""

from __future__ import annotations

import sys

from crawlclear.engine import check_url, resolve_group
from crawlclear.fetch import robots_url_for, validate_url
from crawlclear.limits import MAX_BYTES, MAX_LINE
from crawlclear.matcher import normalize_path, normalize_pattern, rule_matches
from crawlclear.parser import parse_robots

_RESULTS = []


def _check(name, condition):
    _RESULTS.append((name, bool(condition)))
    print(("PASS " if condition else "FAIL ") + name)


def run() -> int:
    # --- RFC 9309 2.2.1 Figure 2: two groups matching one token merge ---
    text = (
        "User-agent: ExampleBot\n"
        "Disallow: /foo\n"
        "Disallow: /bar\n"
        "\n"
        "User-agent: ExampleBot\n"
        "Disallow: /baz\n"
    )
    robots = parse_robots(text)
    group = resolve_group(robots, "ExampleBot")
    _check("rfc-figure-2-merge", len(group.rules) == 3)
    _check("rfc-figure-2-merge-via",
           group.via == "merged-groups")
    _check("rfc-figure-2-baz-blocked",
           check_url(robots, "ExampleBot", "https://a.com/baz").verdict == "DISALLOWED")

    # --- RFC 9309 2.2.1 Figure 3: no matching group -> * fallback ---
    text = "User-agent: *\nDisallow: /foo\nDisallow: /bar\n\n" \
           "User-agent: BazBot\nDisallow: /baz\n"
    robots = parse_robots(text)
    _check("rfc-figure-3-fallback-star",
           resolve_group(robots, "OtherBot").via == "fallback-star")
    _check("rfc-figure-3-foo-blocked-for-otherbot",
           check_url(robots, "OtherBot", "https://a.com/foo").verdict == "DISALLOWED")
    _check("rfc-figure-3-baz-allowed-for-otherbot",
           check_url(robots, "OtherBot", "https://a.com/baz").verdict == "ALLOWED")

    # --- RFC 9309 2.2.1: no match, no * -> everything allowed ---
    robots = parse_robots("User-agent: BazBot\nDisallow: /baz\n")
    _check("rfc-no-group-allowed",
           resolve_group(robots, "Nobody").via == "no-group")
    _check("rfc-no-group-url-allowed",
           check_url(robots, "Nobody", "https://a.com/x").verdict == "ALLOWED")

    # --- RFC 9309 2.2.2: longest match wins (section 5.2 example) ---
    text = "User-agent: foobot\nAllow: /example/page/\n" \
           "Disallow: /example/page/disallowed.gif\n"
    robots = parse_robots(text)
    r = check_url(robots, "foobot", "https://a.com/example/page/disallowed.gif")
    _check("rfc-5-2-longest-match", r.verdict == "DISALLOWED"
           and r.winner is not None and r.winner.line == 3)
    r = check_url(robots, "foobot", "https://a.com/example/page/other.gif")
    _check("rfc-5-2-allow-shorter", r.verdict == "ALLOWED")

    # --- RFC 9309 2.2.2: equivalent allow/disallow -> allow (tie) ---
    text = "User-agent: a\nDisallow: /x\nAllow: /x\n"
    robots = parse_robots(text)
    r = check_url(robots, "a", "https://a.com/x")
    _check("rfc-tie-allow-wins", r.verdict == "ALLOWED"
           and r.winner is not None and r.winner.tie_break_allow)

    # --- RFC 9309 2.2.2: /robots.txt implicitly allowed ---
    text = "User-agent: *\nDisallow: /\n"
    robots = parse_robots(text)
    _check("robots-txt-uri-implicitly-allowed",
           check_url(robots, "a", "https://a.com/robots.txt").verdict == "ALLOWED")

    # --- RFC 9309 2.2.2 Figure 4: percent-encoding normalization ---
    _check("figure4-unreserved-decode",
           rule_matches(normalize_pattern("/foo/bar/baz"),
                        normalize_path("/foo/bar/%62%61%7A")))
    _check("figure4-nonascii-stays-encoded",
           rule_matches(normalize_pattern("/foo/bar/ツ"),
                        normalize_path("/foo/bar/%E3%83%84")))
    _check("figure4-reserved-stays-encoded",
           rule_matches(normalize_pattern("/foo/bar?baz=%3A"),
                        normalize_path("/foo/bar?baz=%3A")))

    # --- RFC 9309 2.2.3: wildcards and anchors ---
    text = "User-agent: *\nDisallow: /*.gif$\nAllow: /example/page/\n"
    robots = parse_robots(text)
    _check("wildcard-dollar-suffix",
           check_url(robots, "a", "https://a.com/pic.gif").verdict == "DISALLOWED")
    _check("wildcard-dollar-not-prefix",
           check_url(robots, "a", "https://a.com/pic.gif?x=1").verdict == "ALLOWED")
    _check("longer-allow-beats-wildcard",
           check_url(robots, "a", "https://a.com/example/page/a.gif").verdict == "ALLOWED")

    # --- RFC 9309 2.2.4: other records must not terminate a group ---
    text = "User-agent: a\nSitemap: https://s/sitemap.xml\nDisallow: /x\n"
    robots = parse_robots(text)
    _check("other-records-do-not-close-group",
           len(robots.groups) == 1 and len(robots.groups[0].rules) == 1)

    # --- rules outside a group are ignored ---
    text = "Disallow: /early\nUser-agent: a\nAllow: /\n"
    robots = parse_robots(text)
    _check("orphan-rule-ignored",
           any(f.code == "CC-003" for f in robots.findings)
           and check_url(robots, "a", "https://a.com/early").verdict == "ALLOWED")

    # --- per-line resilience: garbage never aborts the file ---
    text = "User-agent: a\n!!!garbage!!!\nDisallow: /x\n"
    robots = parse_robots(text)
    _check("per-line-resilience",
           len(robots.groups[0].rules) == 1
           and check_url(robots, "a", "https://a.com/x").verdict == "DISALLOWED")

    # --- empty group implicitly allows everything ---
    text = "User-agent: a\nUser-agent: b\nDisallow: /x\n"
    robots = parse_robots(text)
    _check("empty-group-allows",
           check_url(robots, "a", "https://a.com/anything").verdict == "ALLOWED"
           and check_url(robots, "b", "https://a.com/x").verdict == "DISALLOWED")

    # --- limits: oversized line truncated, oversized body flagged ---
    big = "User-agent: a\nDisallow: /" + "x" * (MAX_LINE + 10) + "\n"
    robots = parse_robots(big)
    _check("oversized-line-truncated",
           any(f.code == "CC-011" for f in robots.findings)
           and len(robots.groups[0].rules[0].pattern) <= MAX_LINE
           and robots.groups[0].rules[0].pattern.startswith(b"/"))

    # --- matcher safety: pathological wildcard patterns cannot hang ---
    evil = "/" + "*" * 400 + "a" * 400
    _check("pathological-wildcard-terminates",
           rule_matches(normalize_pattern(evil),
                        normalize_path("/" + "a" * 2000)) in (True, False))

    # --- fetch guard: private hosts refused, origin builder strict ---
    ok, _host, finding = validate_url("http://127.0.0.1/robots.txt")
    _check("fetch-guard-loopback-refused",
           not ok and finding is not None and finding.code == "CC-021")
    ok, _host, finding = validate_url("http://user:pw@example.com/robots.txt")
    _check("fetch-guard-userinfo-refused",
           not ok and finding is not None and finding.code == "CC-020")
    ok, _host, _f = validate_url("http://example.com:8080/robots.txt")
    _check("fetch-guard-port-refused", not ok)
    try:
        robots_url_for("https://example.com")
        _check("origin-builder-ok", True)
    except ValueError:
        _check("origin-builder-ok", False)

    # --- RFC 9309 2.5: parse cap is at least 500 KiB ---
    _check("parse-cap-at-least-500kib", MAX_BYTES >= 500 * 1024)

    failed = [n for n, ok in _RESULTS if not ok]
    print(f"\nselfcheck: {len(_RESULTS) - len(failed)}/{len(_RESULTS)} passed")
    if failed:
        print("FAILED:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run())
