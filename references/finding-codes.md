# Finding codes (CC-001..CC-024)

Every finding carries: code, severity, message, and — where applicable —
the line number and the raw text quoted as `data:` evidence. Severities:
`info`, `low`, `medium`, `high`. `--strict` forces exit code 1 when any
`high` finding is present.

## Parser findings

| code | name | severity | meaning |
| --- | --- | --- | --- |
| CC-001 | no-content | info | the body has no directives at all; every URL is allowed |
| CC-002 | oversized-file | high | body exceeded the 512 KiB parse cap (RFC 9309 §2.5 floor) and was truncated before parsing; verdicts cover only parsed content |
| CC-003 | orphan-rule | medium | allow/disallow/crawl-delay outside any user-agent group; ignored (RFC 9309 §2.2.2) |
| CC-004 | unknown-directive | info | unknown or malformed record; recorded as data, ignored; it does NOT terminate a group (RFC 9309 §2.2.4) |
| CC-005 | empty-path | low | allow/disallow with empty value never matches anything |
| CC-006 | duplicate-group-token | medium | same product token in several groups; RFC 9309 §2.2.1 merges them at match time — verdicts account for the merge |
| CC-007 | bad-crawl-delay | low | crawl-delay is not a non-negative integer; ignored |
| CC-008 | bad-sitemap | low | sitemap value is not an absolute http/https URL; ignored |
| CC-009 | control-char | medium | control characters stripped from a line before parsing |
| CC-010 | bad-escape | low | percent sequence without two hex digits; compared literally |
| CC-011 | long-line | medium | line exceeded 2048 chars and was truncated before parsing |
| CC-012 | too-many-rules | high | rule cap (20 000) reached; remaining rules ignored — verdicts are partial |
| CC-013 | too-many-groups | high | group cap (1000) reached; remaining groups ignored |
| CC-014 | malformed-path | medium | rule path does not start with `/`; rule ignored (ABNF: `path-pattern = "/" ...`) |
| CC-017 | long-pattern | medium | rule pattern exceeds 2048 octets; rule ignored |

## URL/check findings

| code | name | severity | meaning |
| --- | --- | --- | --- |
| CC-015 | bad-url | high | URL refused: must be absolute http/https without embedded credentials |
| CC-016 | unencoded-url | low | URL path contains characters that should be percent-encoded; encoded before comparison |
| CC-018 | long-url-path | high | URL path+query exceeds 4096 octets; URL refused |
| CC-025 | bad-ua | high | product token empty or starts outside `[A-Za-z_-]` (RFC 9309 §2.2.1) |

## Encoding findings

| code | name | severity | meaning |
| --- | --- | --- | --- |
| CC-019 | bad-encoding | medium | body is not valid UTF-8; undecodable octets replaced before parsing (RFC 9309 §2.2.1.5 per-line resilience still applies) |

## Fetch-mode findings (network mode only)

| code | name | severity | meaning |
| --- | --- | --- | --- |
| CC-020 | fetch-blocked-scheme | high | refused: scheme not http/https, non-default port, or embedded userinfo |
| CC-021 | fetch-blocked-host | high | refused: hostname does not resolve or resolves to a private, loopback, link-local, reserved or multicast address |
| CC-022 | fetch-redirect-blocked | high | redirect left the safe URL policy or exceeded five consecutive hops (RFC 9309 §2.3.1.2) |
| CC-023 | fetch-not-robots | high | HTTP 200 response looks like an HTML page (soft-404?); parsing still attempted — verdict may be meaningless |
| CC-024 | fetch-http-error | medium | 4xx → robots unavailable: allow-all per §2.3.1.3; 5xx/network failure → unreachable: complete disallow per §2.3.1.4 |
