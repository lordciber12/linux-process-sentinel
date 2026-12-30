"""JSON-serializable snapshot builders used by the CLI (and later the web UI)."""
from __future__ import annotations

import datetime
import time

from . import collector
from .i18n import both
from .persistence import PersistenceIndex, PersistenceRoots
from .provenance import Provenance
from .scoring import score_process

MAX_CMDLINE = 512


def make_services(proc_root="/proc", passwd_path="/etc/passwd", provenance=None,
                  persistence=None, fs=None, clk_tck=None):
    ctx = collector.make_context(proc_root, passwd_path, fs, clk_tck)
    if provenance is None:
        provenance = Provenance()
    if persistence is None:
        homes = sorted(set(h for _, h in ctx["users"].values() if h))
        persistence = PersistenceIndex(PersistenceRoots(home_dirs=homes, proc_root=proc_root))
    return {"ctx": ctx, "prov": provenance, "pers": persistence}


def analyze(proc, svc):
    exe = proc["exe"]
    prov = svc["prov"].lookup(exe, proc["exe_deleted"]) if not proc["kernel_thread"] else None
    pers = []
    if not proc["kernel_thread"]:
        pers = svc["pers"].find(exe, proc["name"], proc["cmdline"], proc["pid"])
    verdict = score_process(proc, prov, pers)
    cmd = " ".join(proc["cmdline"]) if proc["cmdline"] else None
    if cmd and len(cmd) > MAX_CMDLINE:
        cmd = cmd[:MAX_CMDLINE] + "..."
    entry = {
        "pid": proc["pid"], "ppid": proc["ppid"], "name": proc["name"], "user": proc["user"],
        "uid": proc["uid"], "cmdline": cmd, "exe": proc["exe"], "exe_deleted": proc["exe_deleted"],
        "exe_memfd": proc["exe_memfd"], "exe_category": proc["exe_category"], "cwd": proc["cwd"],
        "state": proc["state"], "start_time": proc["start_time"], "threads": proc["threads"],
        "kernel_thread": proc["kernel_thread"], "capabilities": proc["caps"],
        "no_new_privs": proc["no_new_privs"], "seccomp": proc["seccomp"],
        "listening": proc["listening"], "established": proc["established"],
        "maps_tmp": proc["maps_tmp"], "ld_preload": proc["ld_preload"],
        "provenance": prov, "persistence": pers,
    }
    entry.update(verdict)
    return entry


def build_snapshot(proc_root="/proc", passwd_path="/etc/passwd", provenance=None,
                   persistence=None, fs=None, clk_tck=None):
    t0 = time.time()
    svc = make_services(proc_root, passwd_path, provenance, persistence, fs, clk_tck)
    ctx = svc["ctx"]
    procs = []
    for pid in collector.list_pids(proc_root, ctx["fs"]):
        p = collector.collect_one(pid, ctx)
        if p is not None:
            procs.append(analyze(p, svc))
    procs.sort(key=lambda e: (-e["score"], e["pid"]))
    counts = {"high": 0, "medium": 0, "low": 0, "unknown": 0}
    for e in procs:
        counts[e["level"].lower()] += 1
        if e["unknown"]:
            counts["unknown"] += 1
    counts["total"] = len(procs)
    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": counts,
        "scan_ms": int((time.time() - t0) * 1000),
        "notes": both("notes.readonly"),
        "processes": procs,
    }


def build_detail(pid, proc_root="/proc", passwd_path="/etc/passwd", provenance=None,
                 persistence=None, fs=None, clk_tck=None):
    """Return the analyzed entry for one PID, or None if it does not exist."""
    svc = make_services(proc_root, passwd_path, provenance, persistence, fs, clk_tck)
    p = collector.collect_one(int(pid), svc["ctx"])
    if p is None:
        return None
    entry = analyze(p, svc)
    entry["notes"] = both("notes.readonly")
    return entry
