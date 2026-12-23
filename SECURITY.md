# Security Policy — crawlclear

## Security model

crawlclear exists to make agents politer and safer, so it holds itself
to the same standard it enforces:

1. **Untrusted content is data.** robots.txt files are served by other
   people's servers. Every raw line is quoted only as `data:`-prefixed
   evidence. No line can change crawlclear's control flow, output
   shape, or permissions. Injection payloads embedded in a robots.txt
   file are covered by tests (`tests/test_adversarial.py::
   TestInjectionAsData`).
2. **No regex, no code execution.** Matching is a bounded greedy
   segment scan over bytes. `eval`, `exec`, `subprocess` on untrusted
   input and unsafe deserialization are absent from the entire
   codebase.
3. **Hard resource caps.** 512 KiB parse cap (RFC 9309 §2.5 floor),
   2048-char lines, 2048-octet patterns, 20 000 rules, 1000 groups,
   1000 URLs per run, 512 KiB fetch read cap, 10 s default timeout,
   5-redirect cap.
4. **SSRF policy (fetch mode only).** http/https schemes only, default
   ports only, no embedded userinfo, every resolved address must be
   public (loopback, private, link-local, reserved, multicast and
   unspecified refused), every redirect hop re-validated. The offline
   core performs zero network I/O.
5. **Fail-closed semantics.** An unreachable robots.txt (5xx / network
   failure) means complete disallow per RFC 9309 §2.3.1.4. crawlclear
   never silently upgrades a failure to a CLEAR verdict.
6. **No secrets, no telemetry.** No configuration files, no
   environment variables, no accounts, no outbound calls beyond the
   explicit fetch subcommand.

## Known limitations (honest list)

- **DNS-TOCTOU (fetch mode).** There is a theoretical window between
  DNS resolution and connection during which a hostile resolver could
  race the gate. Mitigations: every resolved address must be public
  and every redirect is re-validated. If this risk is unacceptable,
  use file mode — the core never touches the network.
- **robots.txt is voluntary.** A CLEAR verdict proves the site's
  declared policy permits the fetch; it is not legal right, and the
  site's server can still serve, log or throttle anything.
- **Crawl-delay is advisory.** It is a non-standard record; crawlclear
  reports it but does not enforce pacing.
- **Google variance.** crawlclear merges all matching groups per RFC
  9309 §2.2.1; Google picks only the most specific group. See
  `references/rfc9309-notes.md`.
- **Only robots.txt.** Meta robots tags, `X-Robots-Tag` headers and
  `llms.txt` are out of scope.

## Reporting a vulnerability

Open a GitHub issue marked `security` or contact the maintainer via
the repository. Please include a minimal reproduction (file or URL
shape) and the affected verdict/output. Do not test SSRF payloads
against systems you do not own; the loopback/private refusals are all
unit-tested offline.
