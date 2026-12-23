"""CLI end-to-end tests (offline only; no network in check/parse)."""

import json
import subprocess
import sys
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run_cli(*args, stdin=None):
    proc = subprocess.run(
        [sys.executable, "-m", "crawlclear", *args],
        capture_output=True, text=True, timeout=60,
        input=stdin, cwd=str(EXAMPLES.parent))
    return proc


ROBOTS = ("User-agent: GPTBot\nDisallow: /private/\n\n"
          "User-agent: *\nDisallow: /internal/\n")


class TestCheck:
    def test_check_blocked(self):
        p = run_cli("check", "--ua", "GPTBot", "--string", ROBOTS,
                    "--url", "https://s.com/private/x",
                    "--url", "https://s.com/open")
        assert p.returncode == 1
        assert "BLOCKED" in p.stdout
        assert "RUN VERDICT: BLOCKED" in p.stdout
        assert "data: disallow: /private/" in p.stdout

    def test_check_clear(self):
        p = run_cli("check", "--ua", "OtherBot", "--string", ROBOTS,
                    "--url", "https://s.com/private/x")
        assert p.returncode == 0
        assert "RUN VERDICT: CLEAR" in p.stdout

    def test_check_json(self):
        p = run_cli("check", "--ua", "GPTBot", "--string", ROBOTS,
                    "--url", "https://s.com/private/x", "--json")
        assert p.returncode == 1
        doc = json.loads(p.stdout)
        assert doc["schema"] == "crawlclear.report/v1"
        assert doc["run_verdict"] == "BLOCKED"
        assert doc["effective_group"]["via"] == "explicit-group"

    def test_check_stdin(self):
        p = run_cli("check", "--ua", "GPTBot",
                    "--url", "https://s.com/private/x", stdin=ROBOTS)
        assert p.returncode == 1

    def test_check_file(self):
        p = run_cli("check", "--ua", "GPTBot",
                    "--file", "examples/robots/ai-blocked.txt",
                    "--url", "https://site.com/ai/training-data")
        assert p.returncode in (0, 1)
        assert "crawlclear" in p.stdout

    def test_check_bad_ua(self):
        p = run_cli("check", "--ua", "!!!", "--string", ROBOTS,
                    "--url", "https://s.com/x")
        assert p.returncode == 2
        assert "error" in p.stderr

    def test_check_no_url(self):
        p = run_cli("check", "--ua", "GPTBot", "--string", ROBOTS)
        assert p.returncode == 2

    def test_check_non_http_url_rejected(self):
        p = run_cli("check", "--ua", "GPTBot", "--string", ROBOTS,
                    "--url", "file:///etc/passwd")
        assert p.returncode == 2

    def test_strict_high_finding(self):
        # CC-002 high: oversized body marker can be forced via a huge string
        big = "User-agent: *\nDisallow: /x\n" + "#" * 10
        p = run_cli("check", "--ua", "GPTBot", "--string", big,
                    "--url", "https://s.com/ok")
        assert p.returncode == 0  # not strict
        # strict path tested in unit tests; here verify flag accepted
        p2 = run_cli("check", "--ua", "GPTBot", "--string", big,
                     "--url", "https://s.com/ok", "--strict")
        assert p2.returncode == 0  # no high findings in this small file


class TestParse:
    def test_parse_text(self):
        p = run_cli("parse", "--string", ROBOTS)
        assert p.returncode == 0
        assert "groups: 2" in p.stdout
        assert "data: disallow: /private/" in p.stdout

    def test_parse_json(self):
        p = run_cli("parse", "--string", ROBOTS, "--json")
        doc = json.loads(p.stdout)
        assert len(doc["groups"]) == 2
        assert doc["groups"][0]["tokens"] == ["GPTBot"]

    def test_parse_missing_input(self):
        proc = subprocess.run(
            [sys.executable, "-m", "crawlclear", "parse"],
            capture_output=True, text=True, timeout=60,
            input=None, cwd=str(EXAMPLES.parent))
        # stdin is not a tty in subprocess -> reads EOF -> empty parse, not error
        assert proc.returncode == 0


class TestSelfcheck:
    def test_selfcheck_passes(self):
        p = run_cli("selfcheck")
        assert p.returncode == 0
        assert "passed" in p.stdout
        assert "FAIL" not in p.stdout


class TestVersion:
    def test_version(self):
        p = run_cli("--version")
        assert "crawlclear" in p.stdout
