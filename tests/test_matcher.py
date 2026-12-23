"""Unit tests for octet normalization and the wildcard matcher."""

import pytest

from crawlclear.matcher import (
    normalize_path,
    normalize_pattern,
    pattern_octets,
    rule_matches,
)


class TestNormalization:
    def test_plain_path_unchanged(self):
        assert normalize_path("/foo/bar?baz=quz") == b"/foo/bar?baz=quz"

    def test_unreserved_escapes_decoded(self):
        # RFC 9309 Figure 4 row 5: %62%61%7A -> baz
        assert normalize_path("/foo/bar/%62%61%7A") == b"/foo/bar/baz"

    def test_reserved_escapes_stay_encoded(self):
        assert normalize_path("/foo/bar?baz=%3A") == b"/foo/bar?baz=%3A"
        assert normalize_path("/a%2Fb") == b"/a%2Fb"

    def test_nonascii_raw_gets_encoded(self):
        assert normalize_path("/foo/ツ") == b"/foo/%E3%83%84"

    def test_nonascii_encoded_stays(self):
        assert normalize_path("/foo/%E3%83%84") == b"/foo/%E3%83%84"

    def test_rule_side_same_pipeline(self):
        assert normalize_pattern("/foo/ツ") == normalize_path("/foo/%E3%83%84")

    def test_bad_escape_kept_literal(self):
        assert normalize_path("/a%zzb") == b"/a%zzb"
        assert normalize_path("/a%2") == b"/a%2"

    def test_percent_itself_not_decoded(self):
        # %25 is '%' - not unreserved, must stay encoded
        assert normalize_path("/a%25b") == b"/a%25b"

    def test_tilde_and_dash_decoded(self):
        assert normalize_path("/a%7E%2D%5F%2E") == b"/a~-_."


class TestWildcard:
    def _m(self, pattern, path):
        return rule_matches(normalize_pattern(pattern),
                            normalize_path(path))

    def test_plain_prefix(self):
        assert self._m("/foo", "/foo/bar")
        # RFC 9309 2.2.2 is byte-prefix matching, not segment-aware:
        # the rule ends before any differing octet -> /fooo IS blocked.
        assert self._m("/foo", "/fooo")
        assert not self._m("/foo", "/fox/bar")

    def test_root_blocks_everything(self):
        assert self._m("/", "/anything/here")

    def test_middle_wildcard(self):
        assert self._m("/a/*/c", "/a/b/c")
        assert self._m("/a/*/c", "/a/b/deeper/c")
        assert not self._m("/a/*/c", "/a/c")
        assert not self._m("/a/*/c", "/a/b/d")

    def test_leading_wildcard(self):
        assert self._m("*.gif", "/pic.gif")
        assert self._m("*.gif", "/a/b/pic.gif")
        # non-anchored = prefix semantics: /pic.gifx starts with *.gif
        assert self._m("*.gif", "/pic.gifx")
        assert not self._m("*.gifx", "/pic.gif")

    def test_multi_wildcard(self):
        assert self._m("/a*b*c", "/aXbYc")
        assert self._m("/a*b*c", "/abc")
        assert not self._m("/a*b*c", "/acb")

    def test_dollar_anchor(self):
        assert self._m("/page$", "/page")
        assert not self._m("/page$", "/page/sub")
        assert not self._m("/page$", "/pagex")

    def test_dollar_with_wildcard(self):
        assert self._m("/*.gif$", "/x/pic.gif")
        assert not self._m("/*.gif$", "/x/pic.gif?raw=1")

    def test_adjacent_wildcards(self):
        assert self._m("/a**b", "/aXb")
        assert self._m("/a**b", "/ab")

    def test_wildcard_only(self):
        assert self._m("*", "/anything")
        assert self._m("*", "/")

    def test_case_sensitive(self):
        assert not self._m("/Admin", "/admin")
        assert not self._m("/admin", "/ADMIN")

    def test_query_included(self):
        assert self._m("/p?x=1", "/p?x=1")
        # differing octet BEFORE the rule end -> no match
        assert not self._m("/p?x=1", "/p?x=2")
        assert self._m("/p?x=1", "/p?x=12")  # prefix of longer query
        assert not self._m("/p?x=1$", "/p?x=2")

    def test_pattern_longer_than_path(self):
        assert not self._m("/very/long/pattern", "/short")

    def test_specificity_octets(self):
        assert pattern_octets(normalize_pattern("/foo")) == 4
        assert pattern_octets(normalize_pattern("/*.gif$")) == 6  # $ excluded


class TestReDosSafety:
    """No regex anywhere; the matcher must terminate on hostile patterns."""

    def test_pathological_many_stars(self):
        pattern = "/" + "*." * 200 + "x"
        path = "/" + "a." * 5000
        # must return quickly either way
        assert rule_matches(normalize_pattern(pattern),
                            normalize_path(path)) in (True, False)

    def test_nested_star_runs(self):
        pattern = "*" * 2000
        path = "a" * 4000
        assert rule_matches(normalize_pattern(pattern),
                            normalize_path(path)) in (True, False)

    def test_repeated_segment_backtrack_shape(self):
        pattern = "/a*a*a*a*a*a*a*a*a*b"
        path = "/a" * 200 + "c"
        assert rule_matches(normalize_pattern(pattern),
                            normalize_path(path)) is False
