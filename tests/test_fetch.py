"""Fetch mode tests against a local loopback HTTP server.

These tests run with --allow-private semantics (the fetch layer is
called directly with allow_private=True) because loopback is refused
by default. Public-URL behavior is tested in test_cli.py via unit
level guards, never against real sites.
"""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from crawlclear.engine import run_check
from crawlclear.fetch import FetchOutcome, fetch_robots, robots_url_for
from crawlclear.parser import parse_robots

ROBOTS = (
    "User-agent: GPTBot\nDisallow: /private/\n\n"
    "User-agent: *\nDisallow: /\n"
)


class _Handler(BaseHTTPRequestHandler):
    behavior = {}

    def do_GET(self):
        mode = self.behavior.get("mode", "ok")
        if mode == "redirect" and self.path == "/robots.txt":
            self.send_response(302)
            self.send_header("Location",
                             self.behavior.get("to", "/robots2.txt"))
            self.end_headers()
            return
        if mode == "teapot":
            self.send_response(418)
            self.end_headers()
            return
        if mode == "error":
            self.send_response(503)
            self.end_headers()
            return
        if mode == "html":
            body = b"<html><body>soft 404</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = (self.behavior.get("body") or ROBOTS).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}", srv
    srv.shutdown()


def _set(srv, **kw):
    _Handler.behavior = kw


class TestGuards:
    def test_loopback_refused_by_default(self):
        out = fetch_robots("http://127.0.0.1/robots.txt")
        assert not out.ok
        assert any(f.code == "CC-021" for f in out.findings)

    def test_private_range_refused(self):
        out = fetch_robots("http://10.1.2.3/robots.txt")
        assert any(f.code == "CC-021" for f in out.findings)

    def test_link_local_refused(self):
        out = fetch_robots("http://169.254.1.1/robots.txt")
        assert any(f.code == "CC-021" for f in out.findings)

    def test_userinfo_refused(self):
        out = fetch_robots("http://user:pw@example.com/robots.txt")
        assert any(f.code == "CC-020" for f in out.findings)

    def test_odd_port_refused(self):
        out = fetch_robots("http://example.com:8080/robots.txt")
        assert any(f.code == "CC-020" for f in out.findings)

    def test_ftp_scheme_refused(self):
        out = fetch_robots("ftp://example.com/robots.txt")
        assert any(f.code == "CC-020" for f in out.findings)

    def test_non_dns_host_refused(self):
        out = fetch_robots("http://this-host-does-not-exist-zzz/robots.txt")
        assert any(f.code == "CC-021" for f in out.findings)

    def test_origin_builder(self):
        assert robots_url_for("https://example.com") == "https://example.com/robots.txt"
        assert robots_url_for("https://example.com/") == "https://example.com/robots.txt"
        with pytest.raises(ValueError):
            robots_url_for("ftp://example.com")
        with pytest.raises(ValueError):
            robots_url_for("https://user:pw@example.com")
        with pytest.raises(ValueError):
            robots_url_for("https://example.com:8443")


class TestFetchSemantics:
    def test_ok_fetch_and_verdicts(self, server):
        base, srv = server
        _set(srv, mode="ok")
        out = fetch_robots(base + "/robots.txt", allow_private=True)
        assert out.ok and out.status == 200
        robots = parse_robots(out.body)
        rep = run_check(robots, "GPTBot", [base + "/private/x", base + "/open"])
        assert rep.results[0].verdict == "DISALLOWED"
        assert rep.results[1].verdict == "ALLOWED"

    def test_404_is_allow_all(self, server):
        base, srv = server
        _set(srv, mode="teapot")  # 418 is in the 4xx range
        out = fetch_robots(base + "/robots.txt", allow_private=True)
        assert out.unavailable and not out.unreachable
        assert any(f.code == "CC-024" for f in out.findings)
        assert "2.3.1.3" in out.findings[-1].message

    def test_5xx_is_fail_closed(self, server):
        base, srv = server
        _set(srv, mode="error")
        out = fetch_robots(base + "/robots.txt", allow_private=True)
        assert out.unreachable
        assert "2.3.1.4" in out.findings[-1].message
        assert "complete disallow" in out.findings[-1].message

    def test_redirect_followed(self, server):
        base, srv = server
        _set(srv, mode="redirect", to="/robots2.txt")
        out = fetch_robots(base + "/robots.txt", allow_private=True)
        assert out.ok
        assert out.redirects == 1
        assert out.final_url.endswith("/robots2.txt")
        assert out.body and "GPTBot" in out.body

    def test_redirect_loop_hits_limit(self, server):
        base, srv = server
        _set(srv, mode="redirect", to="/robots.txt")
        out = fetch_robots(base + "/robots.txt", allow_private=True)
        assert not out.ok
        assert any(f.code == "CC-022" for f in out.findings)

    def test_html_body_flagged(self, server):
        base, srv = server
        _set(srv, mode="html")
        out = fetch_robots(base + "/robots.txt", allow_private=True)
        assert out.ok  # parsing still attempted
        assert any(f.code == "CC-023" for f in out.findings)
