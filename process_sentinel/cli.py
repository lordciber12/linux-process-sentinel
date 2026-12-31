"""Command line interface (read-only)."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import api
from .i18n import t

LEVELS = ["LOW", "MEDIUM", "HIGH"]
COLORS = {"HIGH": "31", "MEDIUM": "33", "LOW": "32", "UNKNOWN": "36"}


def default_lang():
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var)
        if v:
            return "es" if v.lower().startswith("es") else "en"
    return "en"


def _color(text, key, on):
    return "\033[%sm%s\033[0m" % (COLORS[key], text) if on else text


def _trunc(s, n):
    s = s or ""
    return s if len(s) <= n else s[:n - 1] + "…"


def render_table(snap, lang, min_level, color):
    floor = LEVELS.index(min_level.upper())
    cols = [("col.pid", 7), ("col.user", 10), ("col.level", 8), ("col.score", 6),
            ("col.conf", 7), ("col.name", 18)]
    lines = ["  ".join(t(lang, k).ljust(w) for k, w in cols) + "  " + t(lang, "col.reason")]
    for p in snap["processes"]:
        if LEVELS.index(p["level"]) < floor:
            continue
        lvl = t(lang, "level." + p["level"])
        cell = lvl.ljust(8)
        shown = _color(cell, p["level"], color)
        reason = p["reasons"][0]["text"][lang] if p["reasons"] else ""
        if p["unknown"]:
            badge = "[%s]" % t(lang, "badge.unknown")
            reason = badge + " " + reason if reason else badge
            if reason.startswith(badge):
                reason = _color(badge, "UNKNOWN", color) + reason[len(badge):]
        row = [str(p["pid"]).ljust(7), _trunc(p["user"] or "?", 10).ljust(10), shown,
               str(p["score"]).ljust(6), t(lang, "conf." + p["confidence"]).ljust(7),
               _trunc(p["name"], 18).ljust(18)]
        lines.append("  ".join(row) + "  " + reason)
    s = snap["summary"]
    lines.append("")
    lines.append(t(lang, "summary.line", high=s["high"], medium=s["medium"], low=s["low"],
                   unknown=s["unknown"], total=s["total"], ms=snap["scan_ms"]))
    lines.append(snap["notes"][lang])
    return "\n".join(lines)


def render_detail(d, lang, color):
    n = t(lang, "show.none")
    out = []
    lvl = _color(t(lang, "level." + d["level"]), d["level"], color)
    out.append("%s %d: %s" % (t(lang, "show.process"), d["pid"], d["name"]))
    out.append("  %s: %s (%d)  %s: %s" % ("Level" if lang == "en" else "Nivel", lvl, d["score"],
                                          t(lang, "show.confidence"), t(lang, "conf." + d["confidence"])))
    out.append("      " + t(lang, "level.%s.meaning" % d["level"]))
    if d["unknown"]:
        out.append("  [%s] %s" % (_color(t(lang, "badge.unknown"), "UNKNOWN", color),
                                  t(lang, "badge.unknown.meaning")))
    if d["kernel_thread"]:
        out.append("  " + t(lang, "show.kernel"))
    out.append("  %s: %s" % (t(lang, "show.user"), d["user"] or "?"))
    out.append("  %s: %s [%s]" % (t(lang, "show.exe"), d["exe"] or t(lang, "show.unreadable"),
                                  t(lang, "cat." + d["exe_category"])))
    out.append("  %s: %s" % (t(lang, "show.cmdline"), d["cmdline"] or n))
    out.append("  %s: %s" % (t(lang, "show.cwd"), d["cwd"] or n))
    out.append("  %s: %s   %s: %s" % (t(lang, "show.state"), d["state"], t(lang, "show.threads"), d["threads"]))
    caps = (d["capabilities"] or {}).get("flags") or []
    out.append("  %s: %s" % (t(lang, "show.caps"), ", ".join(caps) or n))
    lis = ["%s/%s:%d" % (s["proto"], s["addr"], s["port"]) for s in d["listening"]]
    out.append("  %s: %s" % (t(lang, "show.listening"), ", ".join(lis) or n))
    est = ["%s:%d (%s)" % (c["remote_addr"], c["remote_port"], c["scope"]) for c in d["established"]]
    out.append("  %s: %s" % (t(lang, "show.established"), ", ".join(est) or n))
    if d["provenance"]:
        out.append("  %s: %s" % (t(lang, "show.provenance"), d["provenance"]["summary"][lang]))
    refs = ["%s line %s" % (r["path"] or r["unit"], r["line"]) if r["line"] is not None
            else str(r["unit"]) for r in d["persistence"]]
    out.append("  %s: %s" % (t(lang, "show.persistence"), "; ".join(refs) or n))
    out.append("  %s:" % t(lang, "show.reasons"))
    for r in d["reasons"]:
        out.append("    [%+d] %s: %s" % (r["weight"], r["rule"], r["text"][lang]))
        out.append("         %s: %s" % (t(lang, "show.verified"), r["verified"][lang]))
    if not d["reasons"]:
        out.append("    " + n)
    if d["unreadable"]:
        out.append("  " + t(lang, "unreadable.some", fields=", ".join(d["unreadable"])))
    out.append("")
    out.append(d["notes"][lang])
    return "\n".join(out)


def build_parser():
    ap = argparse.ArgumentParser(prog="process-sentinel",
                                 description="Read-only Linux process risk viewer / "
                                             "Visor de riesgo de procesos (solo lectura)")
    sub = ap.add_subparsers(dest="cmd")
    sub.required = True
    for name in ("scan", "show"):
        sp = sub.add_parser(name)
        sp.add_argument("--lang", choices=["es", "en"], default=None)
        sp.add_argument("--proc-root", default="/proc")
        sp.add_argument("--json", action="store_true")
        if name == "scan":
            sp.add_argument("--min-level", choices=["low", "medium", "high"], default="low")
        else:
            sp.add_argument("pid")
    sv = sub.add_parser("serve", help="local read-only web UI on 127.0.0.1 / interfaz web local de solo lectura")
    sv.add_argument("--port", type=int, default=8787)
    sv.add_argument("--proc-root", default="/proc")
    return ap


def main(argv=None, out=None):
    out = out or sys.stdout
    args = build_parser().parse_args(argv)
    if args.cmd == "serve":
        from . import server
        if not 0 <= args.port <= 65535:
            sys.stderr.write("invalid port / puerto inválido\n")
            return 2
        return server.serve(args.port, args.proc_root, out)
    lang = args.lang or default_lang()
    color = hasattr(out, "isatty") and out.isatty() and "NO_COLOR" not in os.environ
    if args.cmd == "scan":
        snap = api.build_snapshot(proc_root=args.proc_root)
        if args.json:
            floor = LEVELS.index(args.min_level.upper())
            snap["processes"] = [p for p in snap["processes"] if LEVELS.index(p["level"]) >= floor]
            out.write(json.dumps(snap, ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(render_table(snap, lang, args.min_level, color) + "\n")
        return 0
    try:
        pid = int(args.pid)
    except ValueError:
        sys.stderr.write(t(lang, "err.badpid", pid=args.pid) + "\n")
        return 2
    d = api.build_detail(pid, proc_root=args.proc_root)
    if d is None:
        sys.stderr.write(t(lang, "err.nopid", pid=pid) + "\n")
        return 1
    if args.json:
        out.write(json.dumps(d, ensure_ascii=False, indent=2) + "\n")
    else:
        out.write(render_detail(d, lang, color) + "\n")
    return 0
