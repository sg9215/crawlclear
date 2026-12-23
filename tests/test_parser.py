"""Parser tests: groups, merging metadata, other records, findings."""

from crawlclear.limits import MAX_LINE, MAX_RULES
from crawlclear.parser import parse_robots


def codes(robots):
    return [f.code for f in robots.findings]


class TestGroups:
    def test_consecutive_ua_lines_share_group(self):
        r = parse_robots("User-agent: a\nUser-agent: b\nDisallow: /x\n")
        assert len(r.groups) == 1
        assert r.groups[0].tokens == ["a", "b"]

    def test_ua_after_rules_starts_new_group(self):
        r = parse_robots("User-agent: a\nDisallow: /x\nUser-agent: b\nDisallow: /y\n")
        assert len(r.groups) == 2

    def test_other_records_do_not_terminate_group(self):
        r = parse_robots(
            "User-agent: a\nSitemap: https://s/s.xml\nCrawl-delay: 2\n"
            "Disallow: /x\n")
        assert len(r.groups) == 1
        assert r.groups[0].crawl_delay == 2
        assert len(r.groups[0].rules) == 1

    def test_trailing_empty_group_kept(self):
        r = parse_robots("User-agent: a\nDisallow: /x\nUser-agent: b\n")
        assert len(r.groups) == 2
        assert r.groups[1].tokens == ["b"]
        assert r.groups[1].rules == []

    def test_star_group(self):
        r = parse_robots("User-agent: *\nDisallow: /private/\n")
        assert r.groups[0].tokens == ["*"]

    def test_token_charset_lenient(self):
        # real-world "GPTBot/1.0" -> leading identifier run kept
        r = parse_robots("User-agent: GPTBot/1.0\nDisallow: /x\n")
        assert r.groups[0].tokens == ["GPTBot"]
        assert "CC-004" in codes(r)

    def test_invalid_ua_ignored(self):
        r = parse_robots("User-agent: (Mozilla)\nDisallow: /x\n")
        assert not r.groups
        assert "CC-004" in codes(r)

    def test_case_insensitive_directive_keys(self):
        r = parse_robots("USER-AGENT: a\nALLOW: /\nDISALLOW: /x\n")
        assert len(r.groups) == 1
        assert {rule.kind for rule in r.groups[0].rules} == {"allow", "disallow"}

    def test_comments_stripped(self):
        r = parse_robots("# header\nUser-agent: a # inline\nDisallow: /x # why\n")
        assert r.groups[0].rules[0].pattern_raw == "/x"


class TestSitemaps:
    def test_sitemap_collected_globally(self):
        r = parse_robots(
            "Sitemap: https://s.com/s.xml\nUser-agent: *\nDisallow: /x\n"
            "Sitemap: https://s.com/s2.xml\n")
        assert len(r.sitemaps) == 2

    def test_bad_sitemap_flagged(self):
        r = parse_robots("Sitemap: not-a-url\n")
        assert "CC-008" in codes(r)
        assert not r.sitemaps

    def test_sitemap_ftp_flagged(self):
        r = parse_robots("Sitemap: ftp://s.com/s.xml\n")
        assert "CC-008" in codes(r)


class TestFindings:
    def test_empty_body(self):
        r = parse_robots("")
        assert "CC-001" in codes(r)

    def test_whitespace_only(self):
        r = parse_robots("\n\n   \n")
        assert "CC-001" in codes(r)

    def test_orphan_rule(self):
        r = parse_robots("Disallow: /early\nUser-agent: a\nAllow: /\n")
        assert "CC-003" in codes(r)

    def test_unknown_directive_recorded(self):
        r = parse_robots("User-agent: a\nMagic: yes\nDisallow: /x\n")
        assert "CC-004" in codes(r)
        assert len(r.groups[0].rules) == 1

    def test_empty_path_noop(self):
        r = parse_robots("User-agent: a\nDisallow:\nAllow:\n")
        assert codes(r).count("CC-005") == 2

    def test_duplicate_group_token(self):
        r = parse_robots("User-agent: a\nDisallow: /x\n\nUser-agent: a\nDisallow: /y\n")
        assert "CC-006" in codes(r)

    def test_bad_crawl_delay(self):
        r = parse_robots("User-agent: a\nCrawl-delay: soon\n")
        assert "CC-007" in codes(r)

    def test_negative_crawl_delay(self):
        r = parse_robots("User-agent: a\nCrawl-delay: -3\n")
        assert "CC-007" in codes(r)

    def test_control_char_stripped(self):
        r = parse_robots("User-agent: a\x00b\nDisallow: /x\n")
        assert "CC-009" in codes(r)
        assert r.groups[0].tokens == ["ab"]

    def test_bad_escape_flagged(self):
        r = parse_robots("User-agent: a\nDisallow: /x%zz\n")
        assert "CC-010" in codes(r)

    def test_long_line_truncated(self):
        r = parse_robots(f"User-agent: a\nDisallow: /{'x' * (MAX_LINE + 5)}\n")
        assert "CC-011" in codes(r)

    def test_malformed_path(self):
        r = parse_robots("User-agent: a\nDisallow: noprefix\nAllow: relative/path\n")
        assert codes(r).count("CC-014") == 2

    def test_no_colon_line(self):
        r = parse_robots("garbage line without colon\nUser-agent: a\nDisallow: /x\n")
        assert "CC-004" in codes(r)
        assert len(r.groups) == 1


class TestLimits:
    def test_rule_cap(self, monkeypatch):
        from crawlclear import parser as parser_mod
        monkeypatch.setattr(parser_mod, "MAX_RULES", 5)
        body = "User-agent: a\n" + "".join(
            f"Disallow: /p{i}\n" for i in range(8))
        r = parser_mod.parse_robots(body)
        assert "CC-012" in codes(r)
        assert r.rule_count == 5

    def test_group_cap(self, monkeypatch):
        from crawlclear import parser as parser_mod
        monkeypatch.setattr(parser_mod, "MAX_GROUPS", 3)
        body = "".join(f"User-agent: b{i}\nDisallow: /x{i}\n"
                       for i in range(6))
        r = parser_mod.parse_robots(body)
        assert "CC-013" in codes(r)
        assert len(r.groups) == 3

    def test_pattern_cap_ignored(self, monkeypatch):
        from crawlclear import parser as parser_mod
        monkeypatch.setattr(parser_mod, "MAX_PATTERN", 64)
        r = parser_mod.parse_robots(
            f"User-agent: a\nDisallow: /{'x' * 100}\n")
        assert "CC-017" in codes(r)
        assert r.rule_count == 0

    def test_oversized_body_flagged(self):
        r = parse_robots("User-agent: a\nDisallow: /x\n",
                         byte_size=600 * 1024, truncated=True)
        assert "CC-002" in codes(r)

    def test_bad_encoding_flagged(self):
        r = parse_robots("User-agent: a\n", bad_encoding=True)
        assert "CC-019" in codes(r)
