"""Local read-only web server (127.0.0.1 only, GET only, stdlib http.server)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socketserver
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import api

BIND_HOST = "127.0.0.1"
PAGE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "index.html")
_INLINE = re.compile(r"<(script|style)>(.*?)</\1>", re.S)
_PID_ROUTE = re.compile(r"^/api/process/([0-9]{1,10})$")


def load_page():
    """Return (html_bytes, csp). Inline script/style are allowed by hash only."""
    with open(PAGE_PATH, "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-8")
    hashes = {"script": [], "style": []}
    for m in _INLINE.finditer(text):
        digest = base64.b64encode(hashlib.sha256(m.group(2).encode("utf-8")).digest()).decode("ascii")
        hashes[m.group(1)].append("'sha256-%s'" % digest)
    csp = ("default-src 'self'; script-src %s; style-src %s; img-src 'self' data:; "
           "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
           "frame-ancestors 'none'") % (" ".join(hashes["script"]) or "'none'",
                                         " ".join(hashes["style"]) or "'none'")
    return raw, csp


class Handler(BaseHTTPRequestHandler):
    server_version = "ProcessSentinel"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    # ---- helpers -------------------------------------------------------
    def _headers(self, ctype, length, csp=None):
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", csp or "default-src 'none'; frame-ancestors 'none'")

    def _send(self, code, body, ctype, csp=None, extra=None):
        self.send_response(code)
        self._headers(ctype, len(body), csp)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8", extra=extra)

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        m = re.match(r"^(localhost|127\.0\.0\.1)(?::([0-9]{1,5}))?$", host)
        if not m:
            return False
        return m.group(2) is None or int(m.group(2)) == self.server.server_address[1]

    # ---- dispatch ------------------------------------------------------
    def _guard(self):
        if not self._host_ok():
            self._json(403, {"error": "forbidden host / host no permitido"})
            return False
        return True

    def _not_allowed(self):
        if not self._guard():
            return
        self._json(405, {"error": "method not allowed: read-only tool / método no permitido: herramienta de solo lectura"},
                   extra={"Allow": "GET"})

    def __getattr__(self, name):
        # Every HTTP verb except GET answers 405 (instead of http.server's 501).
        if name.startswith("do_") and name != "do_GET":
            return self._not_allowed
        raise AttributeError(name)

    def do_GET(self):
        if not self._guard():
            return
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        try:
            if path in ("/", "/index.html"):
                body, csp = self.server.page
                self._send(200, body, "text/html; charset=utf-8", csp)
            elif path == "/api/processes":
                self._json(200, self.server.snapshot_fn())
            else:
                m = _PID_ROUTE.match(path)
                if m:
                    d = self.server.detail_fn(int(m.group(1)))
                    if d is None:
                        self._json(404, {"error": "process not found / proceso no encontrado"})
                    else:
                        self._json(200, d)
                else:
                    self._json(404, {"error": "not found / no encontrado"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # never leak tracebacks to the client
            self._json(500, {"error": "internal error / error interno"})

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", True):
            BaseHTTPRequestHandler.log_message(self, fmt, *args)


class Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(port=8787, proc_root="/proc", snapshot_fn=None, detail_fn=None, verbose=True):
    """Create (but do not start) a server bound to 127.0.0.1 only."""
    srv = Server((BIND_HOST, port), Handler)
    srv.page = load_page()
    srv.snapshot_fn = snapshot_fn or (lambda: api.build_snapshot(proc_root=proc_root))
    srv.detail_fn = detail_fn or (lambda pid: api.build_detail(pid, proc_root=proc_root))
    srv.verbose = verbose
    return srv


def serve(port=8787, proc_root="/proc", out=None):
    srv = make_server(port, proc_root)
    url = "http://%s:%d" % (BIND_HOST, srv.server_address[1])
    if out is not None:
        out.write("Linux Process Sentinel (read-only) -> %s\nCtrl+C to stop / para detener\n" % url)
        out.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
