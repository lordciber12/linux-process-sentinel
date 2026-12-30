"""Package provenance of an executable (read-only).

Vocabulary is deliberately limited to: owned by package X (manager), hash
matches / does not match the package manifest, not owned by any installed
package, unknown.
"""
from __future__ import annotations

import glob
import hashlib
import os
import shutil
import subprocess

from .i18n import both

_MERGED = ("bin", "sbin", "lib", "lib32", "lib64")


def path_variants(path):
    """The path plus its usr-merge counterpart (/bin/x <-> /usr/bin/x)."""
    out = [path]
    if path.startswith("/usr/"):
        rest = path[5:]
        if rest.split("/", 1)[0] in _MERGED:
            out.append("/" + rest)
    else:
        first = path.lstrip("/").split("/", 1)[0]
        if first in _MERGED:
            out.append("/usr" + path)
    return out


def _md5_file(path):
    try:
        h = hashlib.md5(usedforsecurity=False)
    except TypeError:  # Python < 3.9
        h = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _default_rpm(path):
    res = subprocess.run(["rpm", "-qf", "--qf", "%{NAME}\n", path], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, timeout=5, universal_newlines=True)
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip().splitlines()[0]
    return None


class Provenance(object):
    def __init__(self, dpkg_info="/var/lib/dpkg/info", pacman_local="/var/lib/pacman/local",
                 fs_root="/", which=shutil.which, rpm_runner=_default_rpm, hasher=_md5_file):
        self.dpkg_info = dpkg_info
        self.pacman_local = pacman_local
        self.fs_root = fs_root
        self.which = which
        self.rpm_runner = rpm_runner
        self.hasher = hasher
        self._dpkg = None
        self._pacman = None
        self._cache = {}
        self._hash_cache = {}

    # -- lazy indexes -------------------------------------------------
    def _dpkg_index(self):
        if self._dpkg is None:
            idx = {}
            if os.path.isdir(self.dpkg_info):
                for lst in sorted(glob.glob(os.path.join(self.dpkg_info, "*.list"))):
                    base = os.path.basename(lst)[:-5]
                    try:
                        with open(lst, encoding="utf-8", errors="replace") as fh:
                            for line in fh:
                                line = line.rstrip("\n")
                                if line.startswith("/"):
                                    idx.setdefault(line, (base.split(":")[0], base))
                    except OSError:
                        continue
                self._dpkg = idx
            else:
                self._dpkg = False
        return self._dpkg

    def _pacman_index(self):
        if self._pacman is None:
            idx = {}
            if os.path.isdir(self.pacman_local):
                for files in sorted(glob.glob(os.path.join(self.pacman_local, "*", "files"))):
                    dirname = os.path.basename(os.path.dirname(files))
                    pkg = "-".join(dirname.split("-")[:-2]) or dirname
                    try:
                        with open(files, encoding="utf-8", errors="replace") as fh:
                            in_files = False
                            for line in fh:
                                line = line.strip()
                                if line.startswith("%"):
                                    in_files = line == "%FILES%"
                                elif in_files and line and not line.endswith("/"):
                                    idx.setdefault("/" + line, pkg)
                    except OSError:
                        continue
                self._pacman = idx
            else:
                self._pacman = False
        return self._pacman

    # -- hash check ---------------------------------------------------
    def _dpkg_hash(self, matched, listbase):
        manifest = os.path.join(self.dpkg_info, listbase + ".md5sums")
        if not os.path.isfile(manifest):
            return "no-manifest"
        want = None
        try:
            with open(manifest, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and parts[1] == matched.lstrip("/"):
                        want = parts[0].lower()
                        break
        except OSError:
            return "no-manifest"
        if want is None:
            return "no-manifest"
        target = os.path.join(self.fs_root, matched.lstrip("/")) if self.fs_root != "/" else matched
        try:
            if target not in self._hash_cache:
                self._hash_cache[target] = self.hasher(target)
            got = self._hash_cache[target]
        except OSError:
            return "unreadable"
        return "verified-match" if got == want else "mismatch"

    # -- public API ---------------------------------------------------
    def lookup(self, exe_path, deleted=False):
        key = (exe_path, deleted)
        if key not in self._cache:
            self._cache[key] = self._lookup(exe_path, deleted)
        return self._cache[key]

    def _lookup(self, exe_path, deleted):
        if not exe_path:
            return self._result("unknown")
        variants = path_variants(exe_path)
        consulted = False
        dpkg = self._dpkg_index()
        if dpkg is not False:
            consulted = True
            for v in variants:
                if v in dpkg:
                    pkg, base = dpkg[v]
                    check = "not-checked" if deleted else self._dpkg_hash(v, base)
                    return self._result("owned", "dpkg", pkg, check)
        pac = self._pacman_index()
        if pac is not False:
            consulted = True
            for v in variants:
                if v in pac:
                    return self._result("owned", "pacman", pac[v], "not-checked" if deleted else "no-manifest")
        if not consulted and self.which("rpm"):
            consulted = True
            for v in variants:
                try:
                    pkg = self.rpm_runner(v)
                except (OSError, subprocess.SubprocessError):
                    pkg = None
                if pkg:
                    return self._result("owned", "rpm", pkg, "not-checked" if deleted else "no-manifest")
        return self._result("not-owned" if consulted else "unknown")

    @staticmethod
    def _result(status, manager=None, package=None, hash_check=None):
        if status == "owned":
            key = {"verified-match": "prov.owned.match", "mismatch": "prov.owned.mismatch",
                   "no-manifest": "prov.owned.nomanifest"}.get(hash_check, "prov.owned.unchecked")
            summary = both(key, pkg=package, mgr=manager)
        elif status == "not-owned":
            summary = both("prov.notowned")
        else:
            summary = both("prov.unknown")
        return {"status": status, "manager": manager, "package": package,
                "hash_check": hash_check, "summary": summary}
