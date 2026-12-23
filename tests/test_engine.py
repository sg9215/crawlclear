"""Engine tests: RFC 9309 semantics end to end."""

import pytest

from crawlclear.engine import (
    RUN_BLOCKED,
    RUN_CLEAR,
    VERDICT_ALLOWED,
    VERDICT_DISALLOWED,
    VERDICT_ERROR,
    check_url,
    clean_ua,
    resolve_group,
    run_check,
)
from crawlclear.parser import parse_robots


class TestCleanUA:
    def test_plain_token(self):
        assert clean_ua("GPTBot") == "GPTBot"

    def test_full_header_string(self):
        assert clean_ua("GPTBot/1.1 (+https://openai.com/gptbot)") == "GPTBot"

    def test_mozilla_style(self):
        assert clean_ua("Mozilla/5.0") == "Mozilla"

    def test_underscore_hyphen(self):
        assert clean_ua("meta-external_agent") == "meta-external_agent"

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            clean_ua("")
        with pytest.raises(ValueError):
            clean_ua("(bot)")
        with pytest.raises(ValueError):
            clean_ua("   ")


class TestGroupResolution:
    def test_exact_match(self):
        r = parse_robots("User-agent: gptbot\nDisallow: /a\n")
        g = resolve_group(r, "GPTBot")
        assert g.via == "explicit-group"
        assert len(g.rules) == 1

    def test_prefix_match(self):
        # crawler GPTBot-News matches gptbot group (prefix, RFC prefix read)
        r = parse_robots("User-agent: gptbot\nDisallow: /a\n")
        assert resolve_group(r, "gptbotnews").via == "explicit-group"

    def test_two_matching_groups_merge(self):
        r = parse_robots(
            "User-agent: gptbot\nDisallow: /a\n\n"
            "User-agent: gpt\nDisallow: /b\n")
        g = resolve_group(r, "gptbot")
        assert g.via == "merged-groups"
        assert len(g.rules) == 2

    def test_fallback_star(self):
        r = parse_robots("User-agent: *\nDisallow: /a\n")
        assert resolve_group(r, "unknown").via == "fallback-star"

    def test_no_group_no_star(self):
        r = parse_robots("User-agent: x\nDisallow: /a\n")
        g = resolve_group(r, "unknown")
        assert g.via == "no-group"
        assert g.rules == []

    def test_crawl_delay_taken_from_matching_group(self):
        r = parse_robots("User-agent: a\nCrawl-delay: 7\nDisallow: /x\n")
        assert resolve_group(r, "a").crawl_delay == 7

    def test_crawl_delay_conflict_max(self):
        r = parse_robots(
            "User-agent: a\nCrawl-delay: 3\nDisallow: /x\n\n"
            "User-agent: a\nCrawl-delay: 9\nDisallow: /y\n")
        g = resolve_group(r, "a")
        assert g.crawl_delay == 9
        assert g.crawl_delay_conflict


class TestVerdicts:
    def _robots(self, text):
        return parse_robots(text)

    def test_disallow_prefix(self):
        r = self._robots("User-agent: *\nDisallow: /admin\n")
        assert check_url(r, "x", "https://s.com/admin/panel").verdict == VERDICT_DISALLOWED
        # byte-prefix matching: /administer starts with /admin -> blocked
        # (same as Google's documented /fish -> /fishies example)
        assert check_url(r, "x", "https://s.com/administer").verdict == VERDICT_DISALLOWED
        assert check_url(r, "x", "https://s.com/admn").verdict == VERDICT_ALLOWED

    def test_query_participates(self):
        r = self._robots("User-agent: *\nDisallow: /*?print=1\n")
        assert check_url(r, "x", "https://s.com/a/b?print=1").verdict == VERDICT_DISALLOWED
        assert check_url(r, "x", "https://s.com/a/b").verdict == VERDICT_ALLOWED

    def test_implicit_robots_txt(self):
        r = self._robots("User-agent: *\nDisallow: /\n")
        res = check_url(r, "x", "https://s.com/robots.txt")
        assert res.verdict == VERDICT_ALLOWED
        assert "implicitly allowed" in res.reason

    def test_wildcard_suffix(self):
        r = self._robots("User-agent: *\nDisallow: /*.pdf$\n")
        assert check_url(r, "x", "https://s.com/doc.pdf").verdict == VERDICT_DISALLOWED
        assert check_url(r, "x", "https://s.com/doc.pdf?dl=1").verdict == VERDICT_ALLOWED

    def test_longest_match_rfc_example(self):
        r = self._robots(
            "User-agent: foobot\nAllow: /example/page/\n"
            "Disallow: /example/page/disallowed.gif\n")
        assert check_url(r, "foobot",
                         "https://e.com/example/page/disallowed.gif"
                         ).verdict == VERDICT_DISALLOWED
        assert check_url(r, "foobot",
                         "https://e.com/example/page/ok.gif"
                         ).verdict == VERDICT_ALLOWED

    def test_tie_prefers_allow(self):
        r = self._robots("User-agent: a\nDisallow: /x\nAllow: /x\n")
        res = check_url(r, "a", "https://s.com/x")
        assert res.verdict == VERDICT_ALLOWED
        assert res.winner.tie_break_allow

    def test_no_rules_in_group_allows(self):
        r = self._robots("User-agent: a\nUser-agent: b\nDisallow: /x\n")
        assert check_url(r, "a", "https://s.com/anything").verdict == VERDICT_ALLOWED

    def test_dedup_identical_rules(self):
        r = self._robots(
            "User-agent: a\nDisallow: /x\nDisallow: /x\nAllow: /x\n")
        res = check_url(r, "a", "https://s.com/x")
        assert res.verdict == VERDICT_ALLOWED  # tie -> allow

    def test_url_with_credentials_refused(self):
        r = self._robots("User-agent: *\nDisallow: /x\n")
        res = check_url(r, "x", "https://user:pw@s.com/page")
        assert res.verdict == VERDICT_ERROR
        assert any(f.code == "CC-015" for f in res.findings)

    def test_non_http_refused(self):
        r = self._robots("User-agent: *\nDisallow: /x\n")
        for url in ("ftp://s.com/a", "file:///etc/passwd",
                    "javascript:alert(1)", "/just/a/path"):
            assert check_url(r, "x", url).verdict == VERDICT_ERROR

    def test_fragment_dropped(self):
        r = self._robots("User-agent: *\nDisallow: /p\n")
        assert check_url(r, "x", "https://s.com/p#frag").verdict == VERDICT_DISALLOWED

    def test_encoding_normalization_applied(self):
        r = self._robots("User-agent: *\nDisallow: /foo/bar/baz\n")
        assert check_url(r, "x",
                         "https://s.com/foo/bar/%62%61%7A").verdict == VERDICT_DISALLOWED

    def test_unicode_path_matched_via_encoding(self):
        r = self._robots("User-agent: *\nDisallow: /foo/bar/ツ\n")
        assert check_url(r, "x",
                         "https://s.com/foo/bar/%E3%83%84").verdict == VERDICT_DISALLOWED
        assert check_url(r, "x",
                         "https://s.com/foo/bar/ツ").verdict == VERDICT_DISALLOWED
        assert check_url(r, "x",
                         "https://s.com/foo/%E3%83%84").verdict == VERDICT_ALLOWED

    def test_unencoded_flagged(self):
        r = self._robots("User-agent: *\nDisallow: /\n")
        res = check_url(r, "x", "https://s.com/a b")
        assert res.verdict == VERDICT_DISALLOWED
        assert any(f.code == "CC-016" for f in res.findings)

    def test_deep_path_ok(self):
        r = self._robots("User-agent: *\nDisallow: /\n")
        url = "https://s.com/" + "a/" * 500
        assert check_url(r, "x", url).verdict == VERDICT_DISALLOWED

    def test_huge_path_refused(self):
        r = self._robots("User-agent: *\nDisallow: /x\n")
        url = "https://s.com/" + "a" * 5000
        res = check_url(r, "x", url)
        assert res.verdict == VERDICT_ERROR
        assert any(f.code == "CC-018" for f in res.findings)


class TestRun:
    def test_run_verdicts_and_exit_codes(self):
        r = parse_robots("User-agent: *\nDisallow: /admin\n")
        rep = run_check(r, "GPTBot",
                        ["https://s.com/ok", "https://s.com/admin/x"],
                        source="test")
        assert rep.run_verdict == RUN_BLOCKED
        assert rep.exit_code == 1

        rep2 = run_check(parse_robots("User-agent: *\nDisallow: /admin\n"),
                         "GPTBot", ["https://s.com/ok"])
        assert rep2.run_verdict == RUN_CLEAR
        assert rep2.exit_code == 0

        rep3 = run_check(parse_robots(""), "GPTBot", ["not-a-url"])
        assert rep3.run_verdict == "ERROR"
        assert rep3.exit_code == 2

    def test_report_json_schema(self):
        import json
        r = parse_robots("User-agent: *\nDisallow: /admin\n")
        rep = run_check(r, "GPTBot", ["https://s.com/admin/x"], source="t")
        doc = json.loads(json.dumps(rep.as_dict()))
        assert doc["schema"] == "crawlclear.report/v1"
        assert doc["tool"] == "crawlclear"
        assert doc["effective_group"]["via"] == "fallback-star"
        assert doc["urls"][0]["winner"]["line"] == 2
        assert doc["urls"][0]["winner"]["octets"] == 6

    def test_strict_mode_high_finding_forces_fail(self):
        r = parse_robots("User-agent: *\nDisallow: /a\n", byte_size=600 * 1024,
                         truncated=True)
        rep = run_check(r, "GPTBot", ["https://s.com/ok"], strict=True)
        assert rep.run_verdict == RUN_CLEAR
        assert rep.exit_code == 1  # CC-002 high forces exit 1
