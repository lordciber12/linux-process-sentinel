import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

from process_sentinel import api, server

from fixtures import Env

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(HERE, "process_sentinel", "web", "index.html")


def page_text():
    with open(PAGE, encoding="utf-8") as fh:
        return fh.read()


def inline_js():
    return re.search(r"<script>(.*?)</script>", page_text(), re.S).group(1)


def i18n_tables():
    js = inline_js()
    m = re.search(r"/\*I18N-BEGIN\*/\s*const I18N = (.*?);\s*/\*I18N-END\*/", js, re.S)
    return json.loads(m.group(1))


class ServerBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = Env()
        e = cls.env
        kw = dict(proc_root=e.proc, passwd_path=e.passwd, provenance=e.provenance(),
                  persistence=e.persistence(), clk_tck=100)
        cls.srv = server.make_server(0, snapshot_fn=lambda: api.build_snapshot(**kw),
                                     detail_fn=lambda pid: api.build_detail(pid, **kw), verbose=False)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.env.close()

    def req(self, method, path, host=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            c.putrequest(method, path, skip_host=True)
            c.putheader("Host", host if host is not None else "127.0.0.1:%d" % self.port)
            if body is not None:
                c.putheader("Content-Length", str(len(body)))
            c.endheaders(body)
            r = c.getresponse()
            return r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read()
        finally:
            c.close()


class TestServer(ServerBase):
    def test_bound_to_loopback_only(self):
        self.assertEqual(self.srv.server_address[0], "127.0.0.1")

    def test_index(self):
        st, hd, body = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("text/html", hd["content-type"])
        self.assertIn(b"Linux Process Sentinel", body)
        self.assertIn(b"<svg", body)

    def test_security_headers(self):
        for path in ("/", "/api/processes"):
            st, hd, _ = self.req("GET", path)
            self.assertEqual(hd["x-content-type-options"], "nosniff")
            self.assertIn("no-store", hd["cache-control"])
            self.assertIn("default-src", hd["content-security-policy"])
        _, hd, _ = self.req("GET", "/")
        csp = hd["content-security-policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertIn("sha256-", csp)

    def test_csp_hashes_match_inline_blocks(self):
        import base64
        import hashlib
        _, hd, body = self.req("GET", "/")
        for tag in ("script", "style"):
            for blk in re.findall(r"<%s>(.*?)</%s>" % (tag, tag), body.decode(), re.S):
                h = "'sha256-%s'" % base64.b64encode(hashlib.sha256(blk.encode()).digest()).decode()
                self.assertIn(h, hd["content-security-policy"])

    def test_api_processes_shape(self):
        st, hd, body = self.req("GET", "/api/processes")
        self.assertEqual(st, 200)
        self.assertIn("application/json", hd["content-type"])
        d = json.loads(body)
        self.assertEqual(sorted(d), ["generated_at", "notes", "processes", "scan_ms", "summary"])
        self.assertEqual(d["summary"]["total"], len(d["processes"]))
        self.assertTrue(any(p["pid"] == 300 for p in d["processes"]))

    def test_api_process_detail(self):
        st, _, body = self.req("GET", "/api/process/300")
        self.assertEqual(st, 200)
        d = json.loads(body)
        self.assertEqual(d["pid"], 300)
        self.assertIn("reasons", d)
        self.assertEqual(self.req("GET", "/api/process/424242")[0], 404)
        self.assertEqual(self.req("GET", "/api/process/abc")[0], 404)
        self.assertEqual(self.req("GET", "/api/process/1;ls")[0], 404)
        self.assertEqual(self.req("GET", "/nope")[0], 404)

    def test_non_get_rejected(self):
        for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
            st, hd, _ = self.req(m, "/api/processes", body=b"x" if m in ("POST", "PUT", "PATCH") else None)
            self.assertEqual(st, 405, m)
            self.assertEqual(hd["allow"], "GET")
        self.assertEqual(self.req("POST", "/", body=b"")[0], 405)
        self.assertEqual(self.req("DELETE", "/api/process/300")[0], 405)

    def test_wrong_host_rejected(self):
        for host in ("evil.example.com", "evil.example.com:%d" % self.port, "127.0.0.1.evil.com",
                     "localhost.evil.com", "127.0.0.1:1", "", "[::1]x"):
            self.assertEqual(self.req("GET", "/", host=host)[0], 403, host)
            self.assertEqual(self.req("GET", "/api/processes", host=host)[0], 403, host)
        self.assertEqual(self.req("POST", "/", host="evil.example.com")[0], 403)
        self.assertEqual(self.req("GET", "/", host="localhost:%d" % self.port)[0], 200)
        self.assertEqual(self.req("GET", "/", host="127.0.0.1")[0], 200)

    def test_query_string_ignored(self):
        self.assertEqual(self.req("GET", "/?x=1")[0], 200)


class TestPage(unittest.TestCase):
    def test_no_external_urls(self):
        text = page_text()
        urls = re.findall(r"https?://[^\s\"'<>)]+", text)
        allowed = ("http://www.w3.org/", "https://github.com/lordciber12/linux-process-sentinel")
        bad = [u for u in urls if not u.startswith(allowed) and not re.match(r"https?://(127\.0\.0\.1|localhost)", u)]
        self.assertEqual(bad, [])
        for pat in (r"\bsrc=\"https?:", r"@import", r"url\(\s*['\"]?https?:", r"<link[^>]+href=\"https?:",
                    r"\bXMLHttpRequest\b", r"\bWebSocket\b", r"sendBeacon", r"\beval\(", r"new Function"):
            self.assertIsNone(re.search(pat, text), pat)

    def test_no_unsafe_dom_sinks(self):
        js = inline_js()
        for pat in (r"\.innerHTML", r"\.outerHTML", r"insertAdjacentHTML", r"document\.write"):
            self.assertIsNone(re.search(pat, js), pat)

    def test_only_same_origin_fetches(self):
        urls = re.findall(r'getJSON\(("[^"]*")', inline_js())
        self.assertGreaterEqual(len(urls), 2)
        for url in urls:
            self.assertTrue(url.startswith('"/api/'), url)
        self.assertEqual(len(re.findall(r"\bfetch\(", inline_js())), 1)

    def test_i18n_key_parity_and_usage(self):
        tabs = i18n_tables()
        self.assertEqual(sorted(tabs), ["en", "es"])
        self.assertEqual(sorted(tabs["en"]), sorted(tabs["es"]))
        for k, v in tabs["es"].items():
            self.assertTrue(v.strip(), k)
        used = set(re.findall(r'data-i18n(?:-ph)?="([^"]+)"', page_text()))
        used |= set(re.findall(r'\bt\("([a-z_0-9]+)"', inline_js()))
        used = set(k for k in used if not k.endswith("_"))
        used |= set(re.findall(r'\["(f_[a-z_0-9]+|c_[a-z]+|col_[a-z]+|sec_[a-z]+|todo_[a-z_]+)"', inline_js()))
        self.assertEqual([k for k in sorted(used) if k not in tabs["en"]], [])
        for lv in ("HIGH", "MEDIUM", "LOW"):
            for pre in ("level_", "meaning_"):
                self.assertIn(pre + lv, tabs["en"])
        for lv in ("high", "medium", "low"):
            self.assertIn("conf_" + lv, tabs["en"])
        for cat in ("system", "home", "hidden", "tmp", "deleted", "memfd", "opt", "other", "unknown", "kernel"):
            self.assertIn("cat_" + cat, tabs["en"])

    def test_banner_and_labels(self):
        tabs = i18n_tables()
        self.assertEqual(tabs["en"]["banner"], "Read-only. Never kills processes or changes your system. "
                                               "A risk level is a hint, not a verdict.")
        self.assertIn("Solo lectura", tabs["es"]["banner"])
        self.assertEqual(tabs["en"]["unknown"], "Unknown")
        self.assertEqual(tabs["es"]["unknown"], "Desconocido")

    def test_no_forbidden_content(self):
        text = page_text().lower()
        for w in ("donat", "funding", "sponsor", "coming soon", "paypal", "patreon"):
            self.assertNotIn(w, text)

    def test_suggestions_never_destructive(self):
        js = inline_js()
        for pat in (r"\bkill\b", r"\bkillall\b", r"\bpkill\b", r"\brm -", r"\bpasswd\b", r"\busermod\b", r"\bchmod\b",
                    r"\bchown\b", r"\bsystemctl (stop|disable|restart)"):
            self.assertIsNone(re.search(pat, js), pat)

    def test_js_syntax_with_node(self):
        node = shutil.which("node")
        if node is None:
            sys.stderr.write("\n[test_js_syntax_with_node] node NOT present: JS syntax not checked\n")
            self.skipTest("node not present")
        sys.stderr.write("\n[test_js_syntax_with_node] node present: %s\n" % node)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
            fh.write(inline_js())
        try:
            r = subprocess.run([node, "--check", fh.name], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            os.unlink(fh.name)


class TestSmoke(unittest.TestCase):
    def test_import_with_warnings_as_errors(self):
        r = subprocess.run([sys.executable, "-W", "error", "-c", "import process_sentinel"], cwd=HERE,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    @unittest.skipUnless(os.path.isdir("/proc/self"), "no /proc")
    def test_scan_real_proc_does_not_crash(self):
        r = subprocess.run([sys.executable, "-m", "process_sentinel", "scan", "--json"], cwd=HERE,
                           capture_output=True, text=True, timeout=240)
        self.assertEqual(r.returncode, 0, r.stderr[-500:])
        d = json.loads(r.stdout)  # crash check only; no claim about the content
        self.assertIn("processes", d)


if __name__ == "__main__":
    unittest.main()
