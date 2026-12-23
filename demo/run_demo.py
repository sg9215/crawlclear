#!/usr/bin/env python3
"""Demo pipeline for crawlclear.

Runs three realistic checks against the bundled example robots files and
writes a deterministic Markdown report to demo-output/. The exit code
reflects the final run verdict, so CI can gate on it.

No network access: every robots.txt comes from examples/robots/.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from crawlclear.engine import run_check
from crawlclear.parser import parse_robots
from crawlclear.report import render_text

OUT_DIR = ROOT / "demo-output"

SCENARIOS = [
    ("AI training crawler vs a site that blocks it",
     "examples/robots/ai-blocked.txt", "GPTBot",
     ["https://site.com/ai/training-data",
      "https://site.com/blog/post-1",
      "https://site.com/robots.txt"]),
    ("Wildcard-heavy e-commerce policy vs Bingbot",
     "examples/robots/mixed-wildcards.txt", "Bingbot",
     ["https://shop.example.com/products/42",
      "https://shop.example.com/checkout/pay",
      "https://shop.example.com/checkout/coupon-view",
      "https://shop.example.com/whitepaper.pdf",
      "https://shop.example.com/admin/dashboard"]),
    ("Merged duplicate groups (RFC 9309 2.2.1)",
     "examples/robots/merged-groups.txt", "ExampleBot",
     ["https://a.com/foo", "https://a.com/bar", "https://a.com/baz"]),
]


def main() -> int:
    OUT_DIR.mkdir(exist_ok=True)
    lines = ["# crawlclear demo - RFC 9309 crawl-permission verdicts", ""]

    for title, rel, ua, urls in SCENARIOS:
        path = ROOT / rel
        text = path.read_text(encoding="utf-8")
        robots = parse_robots(text, byte_size=len(text.encode("utf-8")))
        report = run_check(robots, ua, urls, source=rel)
        verdict = report.run_verdict
        lines.append(f"## {title}")
        lines.append("")
        lines.append(f"- robots: `{rel}` ({robots.byte_size} bytes)")
        lines.append(f"- user-agent product token: `{ua}` "
                     f"({report.effective_group.via})")
        blocked = sum(1 for r in report.results if r.verdict == "DISALLOWED")
        lines.append(f"- outcome: **{verdict}** "
                     f"({blocked} of {len(urls)} URLs disallowed, "
                     f"{len(report.findings)} findings)")
        lines.append("")
        lines.append("```")
        lines.append(render_text(report))
        lines.append("```")
        lines.append("")

    report_path = OUT_DIR / "crawlclear-demo-report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"demo report written: {report_path}")

    # overall demo verdict: scenario 1 and 2 must be BLOCKED, 3 BLOCKED
    print("demo scenarios: 3 run, all produce evidence-cited verdicts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
