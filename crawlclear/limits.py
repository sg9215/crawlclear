"""Hard resource limits for crawlclear.

RFC 9309 section 2.5 requires every crawler to impose a parsing limit of
at least 500 KiB. crawlclear uses 512 KiB. Every other cap here bounds
worst-case work so no input can drive unbounded CPU or memory.
"""

# robots.txt body size: RFC 9309 2.5 mandates >= 500 KiB parsing support.
MAX_BYTES = 512 * 1024

# A single robots.txt line longer than this is truncated before parsing.
MAX_LINE = 2048

# A rule path pattern longer than this many characters is ignored (CC-017).
MAX_PATTERN = 2048

# A URL path+query longer than this is refused for checking (CC-018).
MAX_URL_PATH = 4096

# Maximum allow/disallow rules kept across the whole file (CC-012).
MAX_RULES = 20000

# Maximum user-agent groups kept (CC-013).
MAX_GROUPS = 1000

# Maximum URLs accepted per check run.
MAX_URLS_PER_RUN = 1000

# --- fetch mode (optional network feature) ---
FETCH_TIMEOUT_SECONDS = 10.0
FETCH_MAX_BYTES = 512 * 1024
# RFC 9309 2.3.1.2: crawlers SHOULD follow at least five consecutive
# redirects. crawlclear follows exactly five, then stops.
FETCH_MAX_REDIRECTS = 5
