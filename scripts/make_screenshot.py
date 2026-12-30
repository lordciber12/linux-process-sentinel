#!/usr/bin/env python3
"""Take REAL screenshots of the served UI against the synthetic fixture tree.

Needs a Chromium/Chrome binary (pass --chrome or set CHROME). Not part of the test suite.
Usage: python3 scripts/make_screenshot.py --chrome /path/to/chrome
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from fixtures import Env  # noqa: E402
from process_sentinel import api, server  # noqa: E402


def shot(chrome, url, out, lang, size):
    prof = tempfile.mkdtemp()
    try:
        cmd = [chrome, "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
               "--user-data-dir=" + prof, "--lang=" + lang, "--window-size=%d,%d" % size,
               "--virtual-time-budget=6000", "--screenshot=" + out, url]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    finally:
        shutil.rmtree(prof, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default=os.environ.get("CHROME") or shutil.which("chromium") or shutil.which("google-chrome"))
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "images"))
    a = ap.parse_args()
    if not a.chrome:
        sys.exit("no chrome/chromium binary found")
    env = Env()
    try:
        srv = server.make_server(
            0,
            snapshot_fn=lambda: api.build_snapshot(proc_root=env.proc, passwd_path=env.passwd, provenance=env.provenance(),
                                                   persistence=env.persistence(), clk_tck=100),
            detail_fn=lambda pid: api.build_detail(pid, proc_root=env.proc, passwd_path=env.passwd, provenance=env.provenance(),
                                                   persistence=env.persistence(), clk_tck=100),
            verbose=False)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d/" % srv.server_address[1]
        shot(a.chrome, base, os.path.join(a.out, "screenshot-ui.png"), "en-US", (1440, 900))
        shot(a.chrome, base + "#pid=300&lang=es", os.path.join(a.out, "screenshot-detail-es.png"), "es-ES", (1440, 1500))
        srv.shutdown()
    finally:
        env.close()


if __name__ == "__main__":
    main()
