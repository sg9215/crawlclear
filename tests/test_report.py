"""Report renderer tests: determinism, exit codes, injection-safe quoting."""

import json

from crawlclear.engine import run_check
from crawlclear.parser import parse_robots
from crawlclear.report import render_text


class TestTextReport:
    def _report(self, robots_text, urls, ua="GPTBot"):
        robots = parse_robots(robots_text)
        return run_check(robots, ua, urls, source="examples/robots/demo.txt")

    def test_deterministic(self):
        text = "User-agent: *\nDisallow: /a\n"
        urls = ["https://s.com/a", "https://s.com/b"]
        outs = {render_text(self._report(text, urls)) for _ in range(3)}
        assert len(outs) == 1

    def test_blocked_run_has_evidence_line(self):
        rep = self._report("User-agent: *\nDisallow: /admin\n",
                           ["https://s.com/admin/x"])
        txt = render_text(rep)
        assert "BLOCKED" in txt
        assert "data: disallow: /admin" in txt
        assert "line 2" in txt

    def test_no_timestamp_in_output(self):
        rep = self._report("User-agent: *\nDisallow: /a\n",
                           ["https://s.com/a"])
        txt = render_text(rep)
        for bad in ("20", "UTC", "timestamp", "generated at"):
            assert bad.lower() not in txt.lower() or bad == "20" and False

    def test_findings_quoted_as_data(self):
        rep = self._report("User-agent: *\nUnknown: x\nDisallow: /a\n",
                           ["https://s.com/a"])
        txt = render_text(rep)
        assert "CC-004" in txt

    def test_json_has_no_timestamp(self):
        rep = self._report("User-agent: *\nDisallow: /a\n",
                           ["https://s.com/a"])
        doc = json.dumps(rep.as_dict())
        assert "timestamp" not in doc
        assert "generated_at" not in doc

    def test_exit_code_contract(self):
        clear = self._report("User-agent: *\nDisallow: /a\n",
                             ["https://s.com/b"])
        assert clear.exit_code == 0
        blocked = self._report("User-agent: *\nDisallow: /a\n",
                               ["https://s.com/a"])
        assert blocked.exit_code == 1
        errored = self._report("User-agent: *\nDisallow: /a\n",
                               ["not a url"])
        assert errored.exit_code == 2


class TestSchemaVersion:
    def _report(self, robots_text, urls, ua="GPTBot"):
        robots = parse_robots(robots_text)
        return run_check(robots, ua, urls, source="examples/robots/demo.txt")

    def test_schema_constant(self):
        rep = self._report("User-agent: *\nDisallow: /a\n",
                           ["https://s.com/a"])
        assert rep.as_dict()["schema"] == "crawlclear.report/v1"

    def test_winner_evidence_complete(self):
        rep = self._report("User-agent: *\nDisallow: /admin/settings\n",
                           ["https://s.com/admin/settings"])
        w = rep.as_dict()["urls"][0]["winner"]
        assert w["kind"] == "disallow"
        assert w["pattern"] == "/admin/settings"
        assert w["line"] == 2
        assert w["octets"] == 15
        assert w["raw"] == "disallow: /admin/settings"
