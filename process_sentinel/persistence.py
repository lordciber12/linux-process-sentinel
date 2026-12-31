"""Find references to an executable in common persistence locations (read-only).

Only the file path and line number are reported, never the line content.
"""
from __future__ import annotations

import os
import re

MAX_FILE = 256 * 1024
MAX_FILES = 3000


class PersistenceRoots(object):
    def __init__(self, systemd_dirs=None, cron_paths=None, rc_local=None, autostart_dirs=None,
                 home_dirs=None, proc_root="/proc"):
        self.systemd_dirs = ["/etc/systemd/system", "/usr/lib/systemd/system"] if systemd_dirs is None else systemd_dirs
        self.cron_paths = ["/etc/crontab", "/etc/cron.d", "/var/spool/cron"] if cron_paths is None else cron_paths
        self.rc_local = ["/etc/rc.local"] if rc_local is None else rc_local
        self.autostart_dirs = ["/etc/xdg/autostart"] if autostart_dirs is None else autostart_dirs
        self.home_dirs = home_dirs  # None -> derived from passwd by caller
        self.proc_root = proc_root


def _walk_files(path, depth=2):
    if os.path.islink(path):
        return
    if os.path.isfile(path):
        yield path
    elif os.path.isdir(path) and depth >= 0:
        try:
            names = sorted(os.listdir(path))
        except OSError:
            return
        for n in names:
            for f in _walk_files(os.path.join(path, n), depth - 1):
                yield f


class PersistenceIndex(object):
    def __init__(self, roots=None):
        self.roots = roots or PersistenceRoots()
        self._lines = None
        self._units = {}

    def _sources(self):
        r = self.roots
        homes = r.home_dirs or []
        for d in r.systemd_dirs:
            yield d, "systemd"
        for h in homes:
            yield os.path.join(h, ".config/systemd/user"), "systemd"
        for p in r.cron_paths:
            yield p, "cron"
        for p in r.rc_local:
            yield p, "rc.local"
        for d in r.autostart_dirs:
            yield d, "autostart"
        for h in homes:
            yield os.path.join(h, ".config/autostart"), "autostart"
            for f in (".bashrc", ".profile"):
                yield os.path.join(h, f), "shell"

    def _load(self):
        lines, count, seen = [], 0, set()
        for root, kind in self._sources():
            for f in _walk_files(root):
                if f in seen or count >= MAX_FILES:
                    continue
                seen.add(f)
                count += 1
                if kind == "systemd":
                    self._units.setdefault(os.path.basename(f), f)
                try:
                    if os.path.getsize(f) > MAX_FILE:
                        continue
                    with open(f, encoding="utf-8", errors="replace") as fh:
                        for n, line in enumerate(fh, 1):
                            s = line.strip()
                            if not s or s.startswith("#"):
                                continue
                            if kind == "systemd" and not s.startswith("Exec"):
                                continue
                            lines.append((f, kind, n, line))
                except OSError:
                    continue
        self._lines = lines

    def find(self, exe_path, name=None, cmdline=None, pid=None):
        """Return list of {kind, path, line, unit}."""
        if self._lines is None:
            self._load()
        needles = []
        if exe_path:
            needles.append(exe_path)
        if cmdline and len(cmdline) > 1 and cmdline[1].startswith("/"):
            needles.append(cmdline[1])
        base = os.path.basename(exe_path) if exe_path else None
        base_re = None
        if base and len(base) >= 4:
            base_re = re.compile(r"(?<![\w./-])" + re.escape(base) + r"(?![\w.-])")
        out = []
        for path, kind, n, line in self._lines:
            if any(nd in line for nd in needles) or (base_re and base_re.search(line)):
                out.append({"kind": kind, "path": path, "line": n, "unit": None})
                if len(out) >= 20:
                    break
        unit = self.unit_of(pid) if pid is not None else None
        if unit:
            out.append({"kind": "cgroup-unit", "path": self._units.get(unit), "line": None, "unit": unit})
        return out

    def unit_of(self, pid):
        if self._lines is None:
            self._load()
        try:
            with open(os.path.join(self.roots.proc_root, str(pid), "cgroup"), encoding="utf-8",
                      errors="replace") as fh:
                text = fh.read()
        except OSError:
            return None
        unit = None
        for line in text.splitlines():
            for comp in line.rsplit(":", 1)[-1].split("/"):
                if comp.endswith(".service"):
                    unit = comp
        return unit
