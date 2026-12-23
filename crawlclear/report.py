"""Deterministic text report renderer for crawlclear.

Same report for the same inputs, byte for byte: no timestamps, no
locale-dependent formatting. Raw robots.txt lines quoted in findings
are UNTRUSTED DATA and are always prefixed with `data:` so an agent
reading the report never mistakes file content for instructions.
"""

from __future__ import annotations

from crawlclear.engine import (
    RUN_BLOCKED,
    RUN_CLEAR,
    RUN_ERROR,
    Report,
    VERDICT_DISALLOWED,
    VERDICT_ERROR,
)

_WIDTH = 66


def render_text(report: Report) -> str:
    out = []
    eg = report.effective_group
    rob = report.robots

    out.append("crawlclear - RFC 9309 crawl-permission verdicts")
    out.append("=" * _WIDTH)
    src = report.source
    out.append(f"robots.txt source : {src}")
    out.append(f"size              : {rob.byte_size} bytes, {rob.line_count} lines, "
               f"{len(rob.groups)} groups, {rob.rule_count} rules")
    via = {
        "explicit-group": "explicit group",
        "merged-groups": "merged groups (RFC 9309 2.2.1)",
        "fallback-star": "* fallback group",
        "no-group": "no matching group, no * group - everything allowed",
    }[eg.via]
    out.append(f"user-agent         : {report.ua_token} ({via})")
    if eg.tokens:
        out.append(f"effective tokens   : {', '.join(eg.tokens)}")
    out.append(f"effective rules    : {len(eg.rules)}")
    if eg.crawl_delay is not None:
        cd = f"{eg.crawl_delay}s"
        if eg.crawl_delay_conflict:
            cd += " (conflicting values across merged groups; most restrictive shown)"
        out.append(f"crawl-delay        : {cd} (non-standard record, advisory only)")
    if rob.sitemaps:
        out.append(f"sitemaps declared  : {len(rob.sitemaps)}")
        for s in rob.sitemaps:
            out.append(f"  - data: {s['url']} (line {s['line']})")
    out.append("")

    out.append(f"URLS ({len(report.results)})")
    out.append("-" * _WIDTH)
    for r in report.results:
        mark = {"ALLOWED": "CLEAR  ", "DISALLOWED": "BLOCKED",
                "ERROR": "ERROR  "}[r.verdict]
        out.append(f"  {mark} {r.url}")
        out.append(f"          path: {r.path if r.path else '(unparsed)'}")
        out.append(f"          {r.reason}")
        if r.winner is not None:
            w = r.winner
            tie = " (allow preferred on tie)" if w.tie_break_allow else ""
            out.append(f"          evidence: line {w.line}: data: {w.raw} "
                       f"({w.octets} octets){tie}")
    out.append("")

    if report.findings:
        out.append(f"FINDINGS ({len(report.findings)})")
        out.append("-" * _WIDTH)
        for f in report.findings:
            where = f"line {f.line}: " if f.line is not None else ""
            raw = f" [{f.raw}]" if f.raw else ""
            out.append(f"  {f.code} {f.severity:6s} {where}{f.message}{raw}")
        out.append("")

    counts = {v: 0 for v in ("ALLOWED", "DISALLOWED", "ERROR")}
    for r in report.results:
        counts[r.verdict] += 1
    out.append(f"RUN VERDICT: {report.run_verdict} "
               f"(allowed {counts['ALLOWED']}, disallowed {counts['DISALLOWED']}, "
               f"error {counts['ERROR']})")
    if report.strict and report.exit_code == 1 and report.run_verdict == RUN_CLEAR:
        high = [f.code for f in report.findings if f.severity == "high"]
        out.append(f"STRICT MODE: high-severity findings force exit 1 ({', '.join(high)})")
    out.append("=" * _WIDTH)
    return "\n".join(out)
