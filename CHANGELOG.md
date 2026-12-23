# Changelog

All notable changes to crawlclear are documented here.
The format follows Keep a Changelog; versioning follows SemVer.

## [1.0.0] - 2026-12-23

### Added

- RFC 9309 robots.txt parser: groups, allow/disallow rules, wildcards
  (`*`), `$` anchors, comments, percent-encoding normalization,
  sitemap collection, crawl-delay as advisory data.
- Evidence-cited verdict engine: per-URL ALLOWED / DISALLOWED with the
  winning rule quoted verbatim (line, raw text, octet count), tie-break
  reporting, group-resolution path (explicit / merged / `*` fallback /
  no-group), implicit `/robots.txt` allowance.
- Merged-group semantics per RFC 9309 2.2.1 Figure 2.
- 24-code finding taxonomy (CC-001..CC-024) with severities.
- Deterministic text + JSON reports (`crawlclear.report/v1`), CI exit
  codes 0/1/2, `--strict` gate on high-severity findings.
- Opt-in SSRF-guarded fetch mode with RFC 9309 2.3.1 failure semantics
  (4xx -> allow-all; 5xx/network -> complete disallow, fail-closed).
- Built-in `selfcheck` replaying RFC 9309's own examples.
- 145 tests including an adversarial suite (injection-as-data, SSRF
  targets, resource exhaustion, pathological wildcards).
