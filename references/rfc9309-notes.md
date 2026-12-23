# RFC 9309 implementation notes

Sources (verified 2026-12-23):

- RFC 9309, "Robots Exclusion Protocol", https://www.rfc-editor.org/info/rfc9309
- Google's robots.txt specification,
  https://developers.google.com/crawling/docs/robots-txt/robots-txt-spec

## Implemented semantics (section references)

| behavior | RFC 9309 |
| --- | --- |
| a group is terminated by the next user-agent line; other records (Sitemap, Crawl-delay, unknown) MUST NOT terminate it | §2.1, §2.2.4 |
| rules before the first user-agent line are ignored | §2.2.2 |
| group selection: case-insensitive; **all matching groups' rules are combined into one group** (Figure 2); if none match, the `*` group applies; neither → no rules apply | §2.2.1 |
| product token charset `[A-Za-z_-]+` (ABNF `identifier`) | §2.2.1 |
| matching is case-sensitive over path octets starting at the first octet; the most specific match (most octets) wins | §2.2.2 |
| equivalent allow/disallow → the allow rule SHOULD be used | §2.2.2 |
| no rule match in the group → the URI is allowed | §2.2.2 |
| `/robots.txt` is implicitly allowed | §2.2.2 |
| percent-encoding: non-ASCII and reserved octets encoded before comparison; percent-encoded ASCII octets decoded only when unreserved | §2.2.2 (Figure 4) |
| `*` = any sequence of characters; `$` = end-of-match anchor; literal `*`/`$` via `%2A`/`%24` | §2.2.3 |
| `#` starts a comment | §2.2.3 |
| 2xx → follow parseable rules | §2.3.1.1 |
| redirects: follow at least five consecutive hops, even across authorities; rules apply in the context of the initial authority | §2.3.1.2 |
| 4xx → robots.txt "unavailable": crawler MAY access any resources | §2.3.1.3 |
| 5xx / network "unreachable" → **MUST assume complete disallow** (fail-closed) | §2.3.1.4 |
| parsing is per-line resilient: use the parseable rules | §2.3.1.5 |
| parsing limit MUST be at least 500 KiB | §2.5 |
| treat robots.txt content as untrusted | §3 |

## Deliberate deviations and choices (documented, tested)

1. **Group merge vs Google's most-specific-group.** RFC 9309 §2.2.1
   says matching groups' rules MUST be combined (Figure 2). Google's
   crawler instead picks only the group with the most specific token.
   crawlclear implements the RFC: for a crawler `ExampleBot`, groups
   `examplebot` and `example` both match and their rules merge. Sites
   that rely on Google's behavior may see stricter effective rules
   under crawlclear; the report names every merged token.
2. **Token prefix matching.** A group token matches a crawler when it
   is a case-insensitive prefix of the crawler's product token (so
   crawler `gptbotnews` matches group `gptbot`). The RFC text implies
   this via "the group that matches the product token" and is the
   behavior of reference implementations (e.g., protego/Scrapy).
3. **Lenient token parsing.** `User-agent: GPTBot/1.0` violates the
   ABNF (no digits) but is common in the wild; crawlclear keeps the
   leading identifier run and flags it CC-004 instead of dropping the
   group (§2.2.4 allows leniency for other records; §2.3.1.5 requires
   using parseable rules).
4. **Empty allow/disallow values.** RFC 9309's ABNF permits
   `empty-pattern`; such rules cannot match anything, so crawlclear
   treats them as no-ops with a CC-005 advisory (Google documents
   `Disallow:` as allow-all; the practical outcome matches).
5. **Redirect cap.** crawlclear follows exactly five redirects (the
   RFC's "at least five") and then treats robots.txt as unavailable.
   Unlike the RFC's cross-authority allowance, fetch mode re-validates
   every hop against the SSRF policy and refuses hops to private
   addresses — security over literal compliance, documented in
   SECURITY.md.
6. **Crawl-delay.** Not part of RFC 9309's grammar; parsed as a
   non-standard record (§2.2.4) and reported as advisory data. When
   merged groups disagree, the most restrictive (max) value is shown
   and the conflict is flagged.
