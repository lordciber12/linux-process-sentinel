import io
import json
import os
import re
import unittest

from process_sentinel import cli, collector, i18n, scoring
from process_sentinel.pathutil import categorize_exe
from process_sentinel.provenance import Provenance

from fixtures import DenyFS, Env, w

FORBIDDEN = re.compile(r"official|oficial|legit|leg[ií]tim|trusted vendor|malware|malicious|malicios", re.I)
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = Env()
        cls.snap = cls.env.snapshot()
        cls.by = dict((p["pid"], p) for p in cls.snap["processes"])

    @classmethod
    def tearDownClass(cls):
        cls.env.close()

    def rules(self, pid):
        return set(r["rule"] for r in self.by[pid]["reasons"])


class TestScenarios(Base):
    def test_benign_package_owned(self):
        p = self.by[100]
        self.assertEqual(p["provenance"]["hash_check"], "verified-match")
        self.assertEqual(p["provenance"]["package"], "goodpkg")
        self.assertEqual(p["level"], "LOW")
        self.assertEqual(p["score"], 0)
        self.assertFalse(p["unknown"])
        self.assertEqual(p["confidence"], "high")
        self.assertIn("package_hash_verified", self.rules(100))
        self.assertIn("hash matches package manifest", p["provenance"]["summary"]["en"])
        self.assertEqual(p["listening"][0]["bind"], "loopback")

    def test_hash_mismatch(self):
        self.assertEqual(self.by[150]["provenance"]["hash_check"], "mismatch")
        self.assertEqual(self.by[150]["level"], "HIGH")
        self.assertIn("package_hash_mismatch", self.rules(150))

    def test_tmp_deleted(self):
        p = self.by[200]
        self.assertTrue(p["exe_deleted"])
        self.assertEqual(p["exe"], "/tmp/.x/payload")
        self.assertEqual(p["level"], "HIGH")
        self.assertTrue({"exe_deleted", "exe_in_tmp", "maps_from_tmp", "persistence_user_writable"} <= self.rules(200))
        self.assertEqual(p["persistence"][0]["path"], os.path.join(self.env.cron, "job"))
        self.assertEqual(p["persistence"][0]["line"], 1)

    def test_hidden_home_listener(self):
        p = self.by[300]
        self.assertTrue({"exe_hidden_home_dir", "listens_all_non_package", "public_conn_from_tmp_home",
                         "ld_preload_present", "persistence_user_writable",
                         "not_package_owned_outside_system"} <= self.rules(300))
        self.assertEqual(p["level"], "HIGH")
        self.assertEqual(p["listening"][0]["port"], 4444)
        self.assertEqual(p["established"][0]["scope"], "public")
        lines = [(x["path"], x["line"]) for x in p["persistence"] if x["line"]]
        bashrc = os.path.join(self.env.home, "bob", ".bashrc")
        self.assertIn((bashrc, 3), lines)
        self.assertNotIn((bashrc, 1), lines)  # comment line skipped
        self.assertEqual(p["persistence"][-1]["unit"], "bad.service")
        self.assertNotIn("value.so", json.dumps(self.snap))  # env values never leak

    def test_kernel_threads(self):
        for pid in (2, 400):
            p = self.by[pid]
            self.assertTrue(p["kernel_thread"])
            self.assertEqual((p["level"], p["confidence"], p["unknown"]), ("LOW", "high", False))
            self.assertEqual(p["exe_category"], "kernel")
            self.assertEqual(p["unreadable"], [])

    def test_unreadable_fields(self):
        deny = DenyFS(["/proc/500/exe", "/proc/500/cwd", "/proc/500/fd", "/proc/500/maps", "/proc/500/environ"])
        snap = self.env.snapshot(fs=deny)
        p = dict((x["pid"], x) for x in snap["processes"])[500]
        self.assertEqual(sorted(p["unreadable"]), ["cwd", "environ", "exe", "fd", "maps"])
        self.assertIsNone(p["exe"])
        self.assertEqual(p["confidence"], "low")
        self.assertEqual(p["score"], 0)  # unreadable never raises risk
        self.assertEqual(p["level"], "LOW")
        self.assertTrue(p["unknown"])
        self.assertEqual(self.by[500]["confidence"], "high")  # same process fully readable

    def test_root_exe_in_home(self):
        self.assertIn("root_exe_user_writable", self.rules(600))
        self.assertEqual(self.by[600]["level"], "HIGH")

    def test_unknown_vs_high(self):
        p = self.by[700]
        self.assertEqual(p["level"], "LOW")
        self.assertTrue(p["unknown"])
        self.assertEqual(self.rules(700), {"not_package_owned_outside_system"})
        self.assertFalse(self.by[300]["unknown"])
        self.assertEqual(self.by[300]["level"], "HIGH")

    def test_fake_kernel_name(self):
        self.assertIn("fake_kernel_thread_name", self.rules(800))
        self.assertEqual(self.by[800]["level"], "MEDIUM")


class TestScoringPure(unittest.TestCase):
    def proc(self, **kw):
        p = {"pid": 1, "exe": "/usr/bin/x", "exe_raw": "/usr/bin/x", "exe_deleted": False, "exe_memfd": False,
             "uid": 1000, "caps": None, "listening": [], "established": [], "maps_tmp": [],
             "ld_preload": False, "kernel_thread": False, "unreadable": [], "name": "x", "cmdline": ["x"]}
        p.update(kw)
        return p

    OWNED = {"status": "owned", "manager": "dpkg", "package": "p", "hash_check": "no-manifest"}
    NOT = {"status": "not-owned", "manager": None, "package": None, "hash_check": None}

    def test_each_rule_fires(self):
        def r(p, prov=None, pers=None):
            return set(x["rule"] for x in scoring.score_process(p, prov, pers)["reasons"])
        lis = [{"proto": "tcp", "addr": "::", "port": 1, "bind": "all"}]
        cron = [{"kind": "cron", "path": "/etc/cron.d/x", "line": 2, "unit": None}]
        est = [{"remote_addr": "8.8.8.8", "remote_port": 1, "scope": "public"}]
        caps = {"flags": ["CAP_SYS_ADMIN"]}
        self.assertIn("exe_deleted", r(self.proc(exe_deleted=True)))
        self.assertIn("exe_deleted", r(self.proc(exe_deleted=True, exe_memfd=True, exe="/memfd:a")))
        self.assertIn("exe_in_tmp", r(self.proc(exe="/dev/shm/a")))
        self.assertIn("exe_in_tmp", r(self.proc(exe="/var/tmp/a")))
        self.assertIn("exe_hidden_home_dir", r(self.proc(exe="/root/.local/a")))
        self.assertNotIn("exe_hidden_home_dir", r(self.proc(exe="/home/u/bin/a")))
        self.assertIn("not_package_owned_outside_system", r(self.proc(exe="/opt/a"), self.NOT))
        self.assertNotIn("not_package_owned_outside_system", r(self.proc(), self.NOT))
        self.assertNotIn("not_package_owned_outside_system", r(self.proc(exe="/opt/a"), {"status": "unknown"}))
        self.assertIn("listens_all_non_package", r(self.proc(listening=lis), self.NOT))
        self.assertNotIn("listens_all_non_package", r(self.proc(listening=lis), self.OWNED))
        self.assertIn("public_conn_from_tmp_home", r(self.proc(exe="/home/a/b", established=est)))
        self.assertNotIn("public_conn_from_tmp_home", r(self.proc(established=est)))
        self.assertIn("dangerous_caps_non_package", r(self.proc(caps=caps), self.NOT))
        self.assertNotIn("dangerous_caps_non_package", r(self.proc(caps=caps, uid=0), self.NOT))
        self.assertIn("root_exe_user_writable", r(self.proc(uid=0, exe="/home/a/b")))
        self.assertIn("ld_preload_present", r(self.proc(ld_preload=True)))
        self.assertIn("maps_from_tmp", r(self.proc(maps_tmp=["/tmp/a.so"])))
        self.assertIn("fake_kernel_thread_name", r(self.proc(cmdline=["[kthreadd]"])))
        self.assertIn("persistence_user_writable", r(self.proc(exe="/tmp/a"), None, cron))
        self.assertNotIn("persistence_user_writable", r(self.proc(), None, cron))

    def test_deleted_after_upgrade_is_light(self):
        self.assertEqual(scoring.score_process(self.proc(exe_deleted=True), self.OWNED, [])["level"], "LOW")
        self.assertEqual(scoring.score_process(self.proc(exe_deleted=True), self.NOT, [])["level"], "HIGH")

    def test_thresholds_and_reduction(self):
        self.assertEqual(scoring.level_for(19), "LOW")
        self.assertEqual(scoring.level_for(20), "MEDIUM")
        self.assertEqual(scoring.level_for(50), "HIGH")
        ok = {"status": "owned", "manager": "dpkg", "package": "p", "hash_check": "verified-match"}
        self.assertEqual(scoring.score_process(self.proc(ld_preload=True), ok, [])["score"], 0)
        self.assertEqual(scoring.score_process(self.proc(maps_tmp=["/tmp/a"], ld_preload=True), ok, [])["score"], 10)

    def test_confidence(self):
        c = scoring.confidence_for
        self.assertEqual(c(self.proc(), self.OWNED), "high")
        self.assertEqual(c(self.proc(unreadable=["exe", "cwd"]), self.OWNED), "medium")
        self.assertEqual(c(self.proc(unreadable=["exe", "cwd", "fd", "maps", "environ"]), self.OWNED), "low")
        self.assertEqual(c(self.proc(), {"status": "unknown"}), "high")
        self.assertEqual(c(self.proc(unreadable=["exe", "cwd", "fd", "maps"]), {"status": "unknown"}), "low")
        self.assertEqual(c(self.proc(kernel_thread=True, unreadable=["exe"]), None), "high")

    def test_reason_shape(self):
        v = scoring.score_process(self.proc(exe="/tmp/a"), None, [])
        r = v["reasons"][0]
        for k in ("rule", "weight", "text", "evidence", "verified", "title"):
            self.assertIn(k, r)
        self.assertEqual(sorted(r["text"]), ["en", "es"])
        self.assertEqual(r["evidence"][0]["path"], "/tmp/a")


class TestCollector(unittest.TestCase):
    def test_caps_decode(self):
        self.assertIn("CAP_SYS_ADMIN", collector.decode_caps("0000000000200000")["flags"])
        self.assertEqual(collector.decode_caps("0000000000000000")["flags"], [])
        self.assertEqual(len(collector.decode_caps("000001ffffffffff")["flags"]), 5)

    def test_ipv6_and_scope(self):
        a = collector._parse_hex_addr("00000000000000000000000001000000")
        self.assertEqual(str(a), "::1")
        self.assertEqual(collector._addr_scope(a), "loopback")
        self.assertEqual(collector._addr_scope(collector._parse_hex_addr("0501A8C0")), "private")
        self.assertEqual(collector._addr_scope(collector._parse_hex_addr("08080808")), "public")
        self.assertEqual(collector._addr_scope(collector._parse_hex_addr("00000000")), "any")

    def test_categories(self):
        self.assertEqual(categorize_exe("/usr/bin/a"), "system")
        self.assertEqual(categorize_exe("/home/u/a"), "home")
        self.assertEqual(categorize_exe("/home/u/.x/a"), "hidden")
        self.assertEqual(categorize_exe("/tmp/a"), "tmp")
        self.assertEqual(categorize_exe("/tmp/a", deleted=True), "deleted")
        self.assertEqual(categorize_exe("/memfd:x", memfd=True), "memfd")
        self.assertEqual(categorize_exe("/opt/a"), "opt")

    def test_basic_fields_and_vanished(self):
        env = Env()
        try:
            ctx = collector.make_context(env.proc, env.passwd, clk_tck=100)
            self.assertIsNone(collector.collect_one(99999, ctx))
            p = collector.collect_one(100, ctx)
            self.assertEqual(p["user"], "root")
            self.assertEqual(p["threads"], 3)
            self.assertEqual(p["start_time"], 1700000000 + 123)
            env.proc_add(900, "m", "/memfd:abc (deleted)", ["m"])
            m = collector.collect_one(900, ctx)
            self.assertTrue(m["exe_memfd"] and m["exe_deleted"])
            self.assertEqual(m["exe_category"], "memfd")
        finally:
            env.close()


class TestProvenance(unittest.TestCase):
    def test_pacman_rpm_variants(self):
        env = Env()
        try:
            w(os.path.join(env.root, "pac", "foo-1.0-1", "files"), "%FILES%\nusr/bin/foo\nusr/share/\n\n%BACKUP%\netc/x\n")
            pv = Provenance(dpkg_info=os.path.join(env.root, "nodpkg"), pacman_local=os.path.join(env.root, "pac"),
                            which=lambda n: None)
            r = pv.lookup("/usr/bin/foo")
            self.assertEqual((r["status"], r["manager"], r["package"], r["hash_check"]),
                             ("owned", "pacman", "foo", "no-manifest"))
            self.assertEqual(pv.lookup("/usr/bin/nope")["status"], "not-owned")
            none = Provenance(dpkg_info="/nonexistent", pacman_local="/nonexistent", which=lambda n: None)
            self.assertEqual(none.lookup("/usr/bin/foo")["status"], "unknown")
            calls = []
            rpm = Provenance(dpkg_info="/nonexistent", pacman_local="/nonexistent", which=lambda n: "/bin/rpm",
                             rpm_runner=lambda p: calls.append(p) or "bar")
            self.assertEqual(rpm.lookup("/usr/bin/bar")["manager"], "rpm")
            self.assertTrue(calls)
            w(os.path.join(env.dpkg, "mm.list"), "/bin/mmtool\n")
            r = env.provenance().lookup("/usr/bin/mmtool")  # usr-merge variant
            self.assertEqual((r["package"], r["hash_check"]), ("mm", "no-manifest"))
        finally:
            env.close()


class TestWording(unittest.TestCase):
    def texts(self):
        out = []
        for r in scoring.RULES:
            for d in (r.title, r.verified, r.templates):
                out.extend(d.values())
        for lang in i18n.STRINGS.values():
            out.extend(lang.values())
        return out

    def test_forbidden_words(self):
        for s in self.texts():
            self.assertIsNone(FORBIDDEN.search(s), s)
        with open(os.path.join(HERE, "docs", "RULES.md"), encoding="utf-8") as fh:
            self.assertIsNone(FORBIDDEN.search(fh.read()))

    def test_rendered_output_wording(self):
        env = Env()
        try:
            self.assertIsNone(FORBIDDEN.search(json.dumps(env.snapshot(), ensure_ascii=False)))
        finally:
            env.close()

    def test_i18n_parity(self):
        self.assertEqual(sorted(i18n.STRINGS["en"]), sorted(i18n.STRINGS["es"]))
        for lang in ("en", "es"):
            self.assertTrue(all(v.strip() for v in i18n.STRINGS[lang].values()))

    def test_rule_texts_bilingual(self):
        for r in scoring.RULES:
            for d in (r.title, r.verified, r.templates):
                self.assertEqual(sorted(d), ["en", "es"])
            self.assertNotEqual(r.title["en"], r.title["es"])

    def test_every_rule_documented(self):
        with open(os.path.join(HERE, "docs", "RULES.md"), encoding="utf-8") as fh:
            doc = fh.read()
        for r in scoring.RULES:
            self.assertIn("`%s`" % r.id, doc)


class TestCLI(Base):
    def run_cli(self, *args):
        buf = io.StringIO()
        rc = cli.main(list(args), out=buf)
        return rc, buf.getvalue()

    def test_json_shape(self):
        rc, out = self.run_cli("scan", "--json", "--proc-root", self.env.proc)
        self.assertEqual(rc, 0)
        d = json.loads(out)
        self.assertEqual(sorted(d), ["generated_at", "notes", "processes", "scan_ms", "summary"])
        self.assertEqual(sorted(d["notes"]), ["en", "es"])
        self.assertEqual(sorted(d["summary"]), ["high", "low", "medium", "total", "unknown"])
        self.assertEqual(d["summary"]["total"], len(d["processes"]))
        for k in ("pid", "level", "score", "confidence", "unknown", "reasons", "provenance", "unreadable"):
            self.assertIn(k, d["processes"][0])

    def test_min_level_and_lang(self):
        rc, out = self.run_cli("scan", "--min-level", "high", "--lang", "es", "--proc-root", self.env.proc)
        self.assertEqual(rc, 0)
        self.assertIn("ALTO", out)
        self.assertNotIn("kworker", out)
        self.assertIn("solo lectura", out)
        rc, out = self.run_cli("scan", "--lang", "en", "--proc-root", self.env.proc)
        self.assertIn("Read-only", out)

    def test_show(self):
        rc, out = self.run_cli("show", "200", "--lang", "es", "--proc-root", self.env.proc)
        self.assertEqual(rc, 0)
        self.assertIn("Razones", out)
        rc, out = self.run_cli("show", "200", "--json", "--proc-root", self.env.proc)
        self.assertEqual(json.loads(out)["pid"], 200)
        self.assertEqual(cli.main(["show", "424242", "--proc-root", self.env.proc], out=io.StringIO()), 1)

    def test_serve_parser(self):
        a = cli.build_parser().parse_args(["serve", "--port", "9000", "--proc-root", "/x"])
        self.assertEqual((a.cmd, a.port, a.proc_root), ("serve", 9000, "/x"))
        self.assertEqual(cli.build_parser().parse_args(["serve"]).port, 8787)
        self.assertEqual(cli.main(["serve", "--port", "70000"], out=io.StringIO()), 2)


if __name__ == "__main__":
    unittest.main()
