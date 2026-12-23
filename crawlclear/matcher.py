"""Octet normalization and wildcard path matching for RFC 9309.

All matching happens over UTF-8 bytes (octets), never over str, because
RFC 9309 2.2.2 defines specificity as "the match that has the most
octets". No regex is used anywhere in this module: the wildcard matcher
is a bounded greedy segment scan, so no pattern can cause catastrophic
backtracking regardless of input.

Normalization rules implemented from RFC 9309 2.2.2 (Figure 4):

- octets outside ASCII, and reserved octets, are percent-encoded before
  comparison (both the URI path and the rule pattern are normalized);
- a percent-encoded ASCII octet in the URI is decoded before comparison
  ONLY when it is unreserved (ALPHA / DIGIT / "-" / "." / "_" / "~");
- reserved or non-ASCII escapes (%3A, %2F, %E3%83%84) stay encoded.
"""

from __future__ import annotations

# RFC 3986 unreserved set: ALPHA / DIGIT / "-" / "." / "_" / "~"
_UNRESERVED = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_HEX = frozenset(b"0123456789abcdefABCDEF")
_WILDCARD = 0x2A  # *
_ANCHOR = 0x24    # $


def _encode_non_ascii(value: str) -> bytes:
    """Percent-encode every non-ASCII character as uppercase UTF-8 octet
    escapes (%E3%83%84 style); ASCII passes through unchanged.
    RFC 9309 2.2.2: octets outside ASCII MUST be percent-encoded before
    comparison, on both the URI and the rule side."""
    raw = bytearray()
    for ch in value:
        code = ord(ch)
        if code > 0x7F:
            for b in ch.encode("utf-8"):
                raw += b"%" + format(b, "02X").encode("ascii")
        else:
            raw.append(code)
    return bytes(raw)


def _decode_unreserved(raw: bytes) -> bytes:
    """Decode %XX escapes whose octet is unreserved; all other escapes stay."""
    out = bytearray()
    i, n = 0, len(raw)
    while i < n:
        b = raw[i]
        if (
            b == 0x25  # %
            and i + 2 < n
            and raw[i + 1] in _HEX
            and raw[i + 2] in _HEX
        ):
            val = int(raw[i + 1 : i + 3], 16)
            if val in _UNRESERVED:
                out.append(val)
                i += 3
                continue
        out.append(b)
        i += 1
    return bytes(out)


def normalize_pattern(value: str) -> bytes:
    """Normalize a robots.txt rule pattern to comparison octets."""
    return _decode_unreserved(_encode_non_ascii(value))


def normalize_path(value: str) -> bytes:
    """Normalize a URL path+query to comparison octets."""
    return _decode_unreserved(_encode_non_ascii(value))


def wildcard_full(body: bytes, s: bytes) -> bool:
    """Full wildcard match: pattern `body` (with * wildcards) covers all of s.

    Greedy segment scan: the first segment must be a prefix of s, middle
    segments must appear in order (leftmost match), and the last segment
    must match as a suffix starting no earlier than the scan position.
    Lengths are bounded upstream, so this is worst-case linear-ish and
    free of catastrophic backtracking (no regex involved).
    """
    if len(body) == 0:
        return len(s) == 0
    segs = body.split(bytes([_WILDCARD]))
    if len(segs) == 1:
        return s == segs[0]
    first = segs[0]
    if not s.startswith(first):
        return False
    pos = len(first)
    for seg in segs[1:-1]:
        if not seg:
            continue
        idx = s.find(seg, pos)
        if idx < 0:
            return False
        pos = idx + len(seg)
    last = segs[-1]
    if not last:
        return True
    start = len(s) - len(last)
    return start >= pos and s[start:] == last


def rule_matches(pattern: bytes, path: bytes) -> bool:
    """RFC 9309 rule matching for one normalized pattern against one path.

    A pattern ending with '$' is an exact (anchored) match; otherwise the
    pattern must match a prefix of the path (RFC 9309 2.2.2: "the match
    evaluates positively if and only if the end of the path from the rule
    is reached before a difference in octets is encountered").
    """
    if not pattern:
        return False
    if pattern.endswith(bytes([_ANCHOR])):
        return wildcard_full(pattern[:-1], path)
    return wildcard_full(pattern + bytes([_WILDCARD]), path)


def pattern_octets(pattern: bytes) -> int:
    """Specificity score: pattern length in octets, excluding the '$' anchor."""
    if pattern.endswith(bytes([_ANCHOR])):
        return len(pattern) - 1
    return len(pattern)
