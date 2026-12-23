"""crawlclear - RFC 9309 crawl-permission verdicts for AI agents.

Clear every URL before your agent fetches it: parse a robots.txt file,
resolve the effective rule group for a product token, and return
evidence-cited ALLOWED / DISALLOWED verdicts per URL.

Zero runtime dependencies, fully offline (fetch mode is optional).
"""

__version__ = "1.0.0"

from crawlclear.engine import check_url, resolve_group, run_check
from crawlclear.parser import parse_robots

__all__ = [
    "__version__",
    "parse_robots",
    "resolve_group",
    "check_url",
    "run_check",
]
