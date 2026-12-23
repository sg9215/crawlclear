"""crawlclear command line interface.

Subcommands:

  parse      parse robots.txt and show groups, findings, sitemaps
  check      verdicts for URLs against a robots.txt (offline; pass the
             file with --file or --string)
  fetch      opt-in network mode: fetch robots.txt under the safe-URL
             policy, then run the same offline verdicts
  selfcheck  replay RFC 9309 examples and security boundaries

Exit codes (check/fetch): 0 CLEAR, 1 BLOCKED (or strict high findings),
2 ERROR / bad input.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from crawlclear import __version__
from crawlclear.engine import run_check
from crawlclear.parser import parse_robots
from crawlclear.report import render_text
from crawlclear.selfcheck import run as run_selfcheck


def _load_text(args) -> str:
    if getattr(args, "file", None):
        try:
            with open(args.file, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            _die(f"cannot read {args.file}: {type(exc).__name__}")
        from crawlclear.limits import MAX_BYTES
        truncated = len(raw) > MAX_BYTES
        text = raw[:MAX_BYTES].decode("utf-8", errors="replace")
        return text
    if getattr(args, "string", None) is not None:
        return args.string
    if not sys.stdin.isatty():
        return sys.stdin.read()
    _die("no robots.txt input: use --file FILE, --string TEXT, or pipe "
         "the file on stdin")
    return ""  # unreachable


def _die(message: str) -> None:
    print(f"crawlclear: error: {message}", file=sys.stderr)
    sys.exit(2)


def cmd_parse(args) -> int:
    text = _load_text(args)
    byte_size = len(text.encode("utf-8"))
    robots = parse_robots(text, byte_size=byte_size)
    if args.json:
        import json
        print(json.dumps({
            "tool": "crawlclear",
            "version": __version__,
            "byte_size": robots.byte_size,
            "line_count": robots.line_count,
            "groups": [
                {"tokens": g.tokens,
                 "rules": [{"kind": r.kind, "pattern": r.pattern_raw,
                            "line": r.line} for r in g.rules],
                 "crawl_delay": g.crawl_delay}
                for g in robots.groups],
            "sitemaps": robots.sitemaps,
            "findings": [f.as_dict() for f in robots.findings],
        }, indent=2))
    else:
        print(render_parse(robots))
    return 0


def render_parse(robots) -> str:
    out = []
    out.append(f"groups: {len(robots.groups)}, rules: {robots.rule_count}, "
               f"sitemaps: {len(robots.sitemaps)}, "
               f"findings: {len(robots.findings)}")
    for i, g in enumerate(robots.groups, start=1):
        delays = f" crawl-delay={g.crawl_delay}s" if g.crawl_delay is not None else ""
        out.append(f"  group {i} (line {g.line_start}): "
                   f"ua={','.join(g.tokens)} rules={len(g.rules)}{delays}")
        for r in g.rules:
            out.append(f"    line {r.line}: data: {r.kind}: {r.pattern_raw}")
    for s in robots.sitemaps:
        out.append(f"  sitemap: data: {s['url']} (line {s['line']})")
    for f in robots.findings:
        where = f"line {f.line}: " if f.line is not None else ""
        out.append(f"  {f.code} {f.severity:6s} {where}{f.message}")
    return "\n".join(out)


def cmd_check(args) -> int:
    if not args.url:
        _die("at least one --url is required")
    if len(args.url) > 1000:
        _die("at most 1000 URLs per run")
    try:
        from crawlclear.engine import clean_ua
        ua = clean_ua(args.ua)
    except ValueError as exc:
        _die(str(exc))
    text = _load_text(args)
    byte_size = len(text.encode("utf-8"))
    robots = parse_robots(text, byte_size=byte_size)
    report = run_check(robots, ua, args.url,
                       source=args.file or "inline", strict=args.strict)
    if args.json:
        import json
        print(json.dumps(report.as_dict(), indent=2))
    else:
        print(render_text(report))
    return report.exit_code


def cmd_fetch(args) -> int:
    from crawlclear.engine import clean_ua
    from crawlclear.fetch import fetch_robots, robots_url_for
    if not args.url:
        _die("at least one --url is required")
    try:
        ua = clean_ua(args.ua)
    except ValueError as exc:
        _die(str(exc))

    if args.robots_url:
        robots_url = args.robots_url
        source = robots_url
    else:
        try:
            robots_url = robots_url_for(args.origin)
        except ValueError as exc:
            _die(str(exc))
        source = args.origin

    # every checked URL must belong to the same host as the robots source
    # (RFC 9309 2.3.1.2: rules apply in the context of the initial authority)
    from urllib.parse import urlsplit
    src_host = (urlsplit(robots_url).hostname or "").lower()
    for u in args.url:
        h = (urlsplit(u).hostname or "").lower()
        if h != src_host:
            _die(f"URL {u} does not belong to the robots.txt authority "
                 f"{src_host}; RFC 9309 applies rules per authority")

    outcome = fetch_robots(robots_url, allow_private=args.allow_private,
                           timeout=args.timeout)
    from crawlclear.limits import MAX_BYTES

    if outcome.unreachable:
        # RFC 9309 2.3.1.4: MUST assume complete disallow (fail-closed)
        print(render_fetch_unreachable(source, outcome, args))
        return 1
    if outcome.unavailable:
        # RFC 9309 2.3.1.3: robots.txt unavailable -> MAY access everything
        print(render_fetch_unavailable(source, outcome, args))
        return 0

    robots = parse_robots(outcome.body or "",
                          byte_size=outcome.byte_size,
                          truncated=outcome.truncated,
                          bad_encoding=outcome.bad_encoding)
    robots.findings.extend(outcome.findings)
    report = run_check(robots, ua, args.url, source=source,
                       strict=args.strict)
    if args.json:
        import json
        doc = report.as_dict()
        doc["fetch"] = {"status": outcome.status,
                        "final_url": outcome.final_url,
                        "redirects": outcome.redirects,
                        "byte_size": outcome.byte_size}
        print(json.dumps(doc, indent=2))
    else:
        print(render_text(report))
    return report.exit_code


def render_fetch_unreachable(source, outcome, args) -> str:
    out = []
    out.append("crawlclear - RFC 9309 crawl-permission verdicts")
    out.append("=" * 66)
    out.append(f"robots.txt source : {source}")
    if outcome.status is not None:
        out.append(f"HTTP status       : {outcome.status}")
    if outcome.error:
        out.append(f"fetch error       : {outcome.error}")
    for f in outcome.findings:
        out.append(f"  {f.code} {f.severity:6s} {f.message}")
    for u in args.url:
        out.append(f"  BLOCKED {u}")
        out.append("          robots.txt unreachable: RFC 9309 2.3.1.4 "
                   "requires assuming complete disallow (fail-closed)")
    out.append("RUN VERDICT: BLOCKED (robots.txt unreachable - fail-closed)")
    out.append("=" * 66)
    return "\n".join(out)


def render_fetch_unavailable(source, outcome, args) -> str:
    out = []
    out.append("crawlclear - RFC 9309 crawl-permission verdicts")
    out.append("=" * 66)
    out.append(f"robots.txt source : {source}")
    if outcome.status is not None:
        out.append(f"HTTP status       : {outcome.status}")
    for f in outcome.findings:
        out.append(f"  {f.code} {f.severity:6s} {f.message}")
    for u in args.url:
        out.append(f"  CLEAR   {u}")
        out.append("          robots.txt unavailable: RFC 9309 2.3.1.3 "
                   "allows access to every resource")
    out.append("RUN VERDICT: CLEAR (robots.txt unavailable - allow-all)")
    out.append("=" * 66)
    return "\n".join(out)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="crawlclear",
        description="RFC 9309 crawl-permission verdicts for AI agents")
    ap.add_argument("--version", action="version",
                    version=f"crawlclear {__version__}")
    sub = ap.add_subparsers(dest="command")

    p = sub.add_parser("parse", help="parse robots.txt, show groups+findings")
    p.add_argument("--file", help="robots.txt path")
    p.add_argument("--string", help="robots.txt content as a literal string")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=cmd_parse)

    p = sub.add_parser("check", help="offline verdicts for URLs")
    p.add_argument("--ua", required=True,
                   help="crawler product token, e.g. GPTBot")
    p.add_argument("--url", action="append", required=True,
                   help="absolute http/https URL to check (repeatable)")
    p.add_argument("--file", help="robots.txt path")
    p.add_argument("--string", help="robots.txt content as a literal string")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--strict", action="store_true",
                   help="exit 1 when any high-severity finding is present")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("fetch", help="network mode: fetch robots.txt then check")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--origin", help="site origin, e.g. https://example.com")
    g.add_argument("--robots-url", help="full robots.txt URL")
    p.add_argument("--ua", required=True,
                   help="crawler product token, e.g. GPTBot")
    p.add_argument("--url", action="append", required=True,
                   help="absolute http/https URL to check (repeatable)")
    p.add_argument("--allow-private", action="store_true",
                   help="allow private/loopback addresses (localhost dev "
                        "and tests only; default refuses them)")
    p.add_argument("--timeout", type=float, default=10.0,
                   help="fetch timeout in seconds (default 10)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--strict", action="store_true",
                   help="exit 1 when any high-severity finding is present")
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser("selfcheck", help="replay RFC 9309 examples")
    p.set_defaults(func=lambda a: run_selfcheck())

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "command", None):
        ap.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
