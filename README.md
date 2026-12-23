<p align="center"><img src="assets/banner.png" alt="crawlclear" width="880"></p>

# CrawlClear

**Clear every URL before your agent fetches it — RFC 9309 robots.txt verdicts with cited evidence, offline.**

[![CI](https://github.com/sg9215/crawlclear/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/crawlclear/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml) [![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](requirements.txt) [![Tests: 145 passed](https://img.shields.io/badge/tests-145%20passed-brightgreen.svg)](tests/)

AI agents fetch web pages constantly, and almost none of them can answer a simple question with evidence: *is this URL actually permitted for my crawler under this site's robots.txt?* Hand-rolled parsers routinely get the subtle parts wrong — longest-match precedence between Allow and Disallow, the `*` fallback group, `$` anchors, wildcard matching, percent-encoding normalization, merged groups — and most agents skip the check entirely. A 2025 ACM WWW study found scrapers selectively respect robots.txt directives, and that AI-related bots are among the least compliant; robots.txt violations are also turning into legal liabilities. Meanwhile the file itself is untrusted input served by other people's servers.

CrawlClear is a standards-exact verdict engine: give it the robots.txt text and your crawler product token, and it returns an ALLOWED / DISALLOWED verdict for every URL **with the winning rule quoted verbatim, line number and octet count** — deterministic, offline, zero dependencies, CI-gateable exit codes. An opt-in network mode fetches robots.txt itself behind an SSRF-guarded policy and applies RFC 9309's failure semantics (4xx → allow-all, 5xx → complete disallow, fail-closed).

## What makes it different

- **Evidence, not vibes.** Every verdict cites the exact rule (`data: line 7: disallow: /admin (6 octets)`), the group-resolution path (explicit, merged, `*` fallback, or no group), and the tie-break when an equivalent allow rule wins per RFC 9309 §2.2.2.
- **RFC 9309, implemented exactly.** Longest-match by octets, allow-preferred ties, merged matching groups (§2.2.1 Figure 2), implicit `/robots.txt` allowance, percent-encoding normalization per §2.2.2 Figure 4, wildcards and `$` anchors per §2.2.3, non-terminating "other records" per §2.2.4. Documented deviations (Google's most-specific-group behavior) are written out in `references/rfc9309-notes.md`.
- **No regex, no ReDoS.** The wildcard matcher is a bounded greedy segment scan over bytes — hostile patterns like `/*/*/*/*...*x` cannot hang it. Hard caps everywhere: 512 KiB file (RFC §2.5 minimum), 2048-char lines, 20k rules, 1k groups.
- **Untrusted content stays data.** Raw robots.txt lines are quoted as `data:` evidence and never interpreted; injection payloads inside the file can change verdicts, never control flow or output shape.
- **Fail-closed fetch semantics.** In fetch mode, an unreachable robots.txt (5xx/network) means *complete disallow* per RFC §2.3.1.4 — the exact opposite of most hand-rolled checkers, which silently allow on failure.

## The problem, precisely

An agent that fetches `https://shop.example.com/checkout/pay` with a crawler UA has, in most stacks, no straightforward way to prove that fetch is permitted. The correct behavior per RFC 9309 requires: pick the groups whose user-agent token is a case-insensitive prefix of your product token; **merge them**; if none match, use the `*` group; normalize percent-encoding on both sides (decode unreserved escapes, keep reserved ones); match the URL path+query against every rule with `*` and `$` semantics; pick the winner by most octets; prefer allow on ties; and know that `/robots.txt` itself is always allowed. That is a lot of edge cases to hand-roll — and getting it wrong either breaks polite crawling or silently over-blocks.

## Installation

```bash
git clone https://github.com/sg9215/crawlclear.git
cd crawlclear
pip install -e .            # optional: installs the `crawlclear` command
# runtime deps: none. dev dep: pytest
```

Python 3.10+ standard library only.

## Usage

### Offline verdicts (recommended — the agent fetches robots.txt itself)

```bash
python -m crawlclear check --ua "SomeBot" --file examples/robots/mixed-wildcards.txt \
  --url "https://shop.example.com/checkout/pay" \
  --url "https://shop.example.com/checkout/coupon-view" \
  --url "https://shop.example.com/products/42?sessionid=abc"
```

```text
crawlclear - RFC 9309 crawl-permission verdicts
==================================================================
robots.txt source : examples/robots/mixed-wildcards.txt
size              : 287 bytes, 13 lines, 2 groups, 5 rules
user-agent         : SomeBot (* fallback group)
effective tokens   : *
effective rules    : 4
crawl-delay        : 2s (non-standard record, advisory only)
sitemaps declared  : 1
  - data: https://shop.example.com/sitemap.xml (line 8)

URLS (3)
------------------------------------------------------------------
  BLOCKED https://shop.example.com/checkout/pay
          path: /checkout/pay
          disallow rule wins at 10 octets
          evidence: line 5: data: disallow: /checkout/ (10 octets)
  CLEAR   https://shop.example.com/checkout/coupon-view
          path: /checkout/coupon-view
          allow rule wins at 21 octets
          evidence: line 6: data: allow: /checkout/coupon-view$ (21 octets)
  BLOCKED https://shop.example.com/products/42?sessionid=abc
          path: /products/42?sessionid=abc
          disallow rule wins at 13 octets
          evidence: line 3: data: disallow: /*?sessionid= (13 octets)

RUN VERDICT: BLOCKED (allowed 1, disallowed 2, error 0)
==================================================================
```

Note what did *not* happen above: `Bingbot` has its own explicit group (`Disallow: /admin/`, crawl-delay 5), so Bingbot checks do **not** inherit the `*` group's rules — `/checkout/pay` is CLEAR for Bingbot per RFC 9309 §2.2.1, which is exactly where most hand-rolled checkers wrongly over-block.

Exit codes: `0` CLEAR, `1` BLOCKED, `2` ERROR. `--strict` forces exit `1` on high-severity findings (oversized file, caps hit, HTML soft-404). `--json` emits `crawlclear.report/v1`.

### Inspect a file first

```bash
python -m crawlclear parse --file robots.txt          # groups, rules, findings
python -m crawlclear parse --file robots.txt --json   # same, machine-readable
```

### Optional network mode

```bash
python -m crawlclear fetch --origin https://example.com \
  --ua "GPTBot" --url "https://example.com/page"
```

Guards: http/https only, default ports only, no userinfo, every resolved address must be public (loopback/private/link-local/reserved/multicast refused — `--allow-private` exists for localhost dev only), 5-redirect cap, 512 KiB read cap, 10 s timeout. RFC 9309 §2.3.1 semantics: 2xx → parse; 4xx → robots unavailable, allow-all; 5xx or network failure → **complete disallow, fail-closed**.

### Self-check

```bash
python -m crawlclear selfcheck   # replays RFC 9309's own examples
```

## Architecture

```
crawlclear/
├── limits.py      hard caps (512 KiB parse floor, line/pattern/rule/group caps)
├── matcher.py     octet normalization + bounded wildcard matcher (no regex)
├── parser.py      RFC 9309 parser -> groups, rules, sitemaps, findings
├── engine.py      group resolution + evidence-cited per-URL verdicts
├── report.py      deterministic text renderer (data:-prefixed evidence)
├── fetch.py       opt-in SSRF-guarded fetch with RFC 2.3.1 failure semantics
├── selfcheck.py   replays RFC 9309's own examples + security boundaries
└── cli.py         parse / check / fetch / selfcheck
```

The offline core (`parser` + `matcher` + `engine` + `report`) performs zero I/O. `fetch.py` is the only module that touches the network, and every request passes the safe-URL policy first.

## Configuration

No configuration files, no environment variables, no accounts. Behavior is controlled entirely by CLI flags:

| flag | effect |
| --- | --- |
| `--json` | machine-readable `crawlclear.report/v1` output |
| `--strict` | exit `1` when any high-severity finding is present |
| `fetch --allow-private` | permit private/loopback targets (localhost dev and tests only) |
| `fetch --timeout N` | fetch timeout seconds (default 10) |

## Security model

- **robots.txt is untrusted data.** Lines are quoted as `data:` evidence and never interpreted as instructions. Injection payloads embedded in the file can change verdicts, not control flow (tested).
- **No regex anywhere.** Wildcard matching is a bounded greedy segment scan; pathological patterns terminate (tested with 2000-star patterns).
- **Hard resource caps.** 512 KiB body (RFC §2.5 requires ≥ 500 KiB), 2048-char lines, 2048-octet patterns, 20 000 rules, 1000 groups, 1000 URLs/run.
- **SSRF policy in fetch mode.** Scheme/port/userinfo allowlist, all-IPs-public DNS gate, per-hop redirect re-validation (5-hop cap), 512 KiB read cap. A hostile resolver racing the DNS gate is a documented residual risk (see `SECURITY.md`).
- **Deterministic outputs.** Same input, same bytes — reports carry no timestamps, so they diff cleanly and can gate CI.
- **Credentials refused.** URLs with embedded userinfo are rejected in every mode.

See `SECURITY.md` for the full model, known limitations and reporting guidance.

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q        # 145 tests: semantics, limits, adversarial, CLI
python -m crawlclear selfcheck    # RFC 9309 examples replay
python demo/run_demo.py           # three-scenario demo, writes demo-output/
```

The 23-test adversarial suite covers: injection-as-data, control characters, null bytes, bidi characters, 30 000-rule files, 5000-group files, megabyte garbage, pathological wildcards, SSRF targets (metadata IPs, link-local, `::1`, `0.0.0.0`), credential URLs, hostile CLI input, and output-shape stability under malformed everything.

## Known limitations

- robots.txt is voluntary — CLEAR proves declared-policy permission, not legal right; enforcement is out of scope by definition (RFC §1: "These rules are not a form of access authorization").
- Group merging follows RFC 9309; Google's crawler instead picks only the most specific group. The difference and its impact are documented in `references/rfc9309-notes.md`.
- fetch mode has a theoretical DNS-TOCTOU window between resolution and connect; use file mode when that risk matters.
- Meta robots tags, `X-Robots-Tag` headers and `llms.txt` are out of scope.
- Crawl-delay is a non-standard record: it is reported as advisory data, not enforced.

## Contributing

Small, focused PRs; every behavior change ships with a test; no new runtime dependencies without a strong justification (the zero-dep property is a feature); adversarial cases welcome. See `CONTRIBUTING.md`.

## License

MIT — see `LICENSE`.
