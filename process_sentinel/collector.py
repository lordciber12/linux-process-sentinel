"""Read-only /proc collector.

Every read goes through an injectable ``fs`` object so tests can use a
synthetic tree and simulate permission errors. Fields that cannot be read are
recorded in ``unreadable`` (value None); that lowers confidence only.
"""
from __future__ import annotations

import ipaddress
import os

from .pathutil import categorize_exe, is_tmp

CAPS = {
    "CAP_DAC_OVERRIDE": 1,
    "CAP_SETUID": 7,
    "CAP_NET_RAW": 13,
    "CAP_SYS_PTRACE": 19,
    "CAP_SYS_ADMIN": 21,
}
READ_FIELDS = ("stat", "status", "cmdline", "exe", "cwd", "fd", "maps", "environ")
MAX_FDS = 4096
MAX_MAPS = 20


class RealFS(object):
    def readlink(self, path):
        return os.readlink(path)

    def read_bytes(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def listdir(self, path):
        return os.listdir(path)


def load_passwd(path="/etc/passwd"):
    """Return {uid: (user, home)}."""
    users = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return users
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 6:
            try:
                uid = int(parts[2])
            except ValueError:
                continue
            users.setdefault(uid, (parts[0], parts[5]))
    return users


def decode_caps(hexmask):
    try:
        mask = int(hexmask, 16)
    except (TypeError, ValueError):
        return None
    flags = [n for n, bit in sorted(CAPS.items(), key=lambda kv: kv[1]) if (mask >> bit) & 1]
    return {"effective": hexmask, "flags": flags}


def _parse_kv(text):
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _addr_scope(ip):
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "any"
    if ip.is_loopback:
        return "loopback"
    if ip.is_global:
        return "public"
    return "private"


def _parse_hex_addr(hexaddr):
    raw = bytes.fromhex(hexaddr)
    if len(raw) == 4:
        return ipaddress.IPv4Address(raw[::-1])
    words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
    return ipaddress.IPv6Address(b"".join(words))


class NetTable(object):
    """inode -> socket entries parsed from <proc_root>/net/{tcp,tcp6,udp,udp6}."""

    def __init__(self, proc_root="/proc", fs=None):
        self.proc_root = proc_root
        self.fs = fs or RealFS()
        self._table = None

    def _load(self):
        table = {}
        for proto in ("tcp", "tcp6", "udp", "udp6"):
            path = os.path.join(self.proc_root, "net", proto)
            try:
                text = self.fs.read_bytes(path).decode("utf-8", "replace")
            except OSError:
                continue
            for line in text.splitlines()[1:]:
                f = line.split()
                if len(f) < 10:
                    continue
                try:
                    laddr, lport = f[1].split(":")
                    raddr, rport = f[2].split(":")
                    entry = {
                        "proto": proto.rstrip("6"),
                        "state": f[3],
                        "local": _parse_hex_addr(laddr),
                        "lport": int(lport, 16),
                        "remote": _parse_hex_addr(raddr),
                        "rport": int(rport, 16),
                    }
                    table[int(f[9])] = entry
                except (ValueError, IndexError):
                    continue
        return table

    def get(self, inode):
        if self._table is None:
            self._table = self._load()
        return self._table.get(inode)


def _classify_socket(entry, listening, established):
    tcp = entry["proto"] == "tcp"
    if (tcp and entry["state"] == "0A") or (not tcp and entry["state"] == "07"):
        local = entry["local"]
        scope = _addr_scope(local)
        bind = {"any": "all", "loopback": "loopback"}.get(scope, "specific")
        item = {"proto": entry["proto"], "addr": str(local), "port": entry["lport"], "bind": bind}
        if item not in listening:
            listening.append(item)
    elif entry["state"] == "01":
        remote = entry["remote"]
        item = {
            "proto": entry["proto"],
            "local_addr": str(entry["local"]),
            "local_port": entry["lport"],
            "remote_addr": str(remote),
            "remote_port": entry["rport"],
            "scope": _addr_scope(remote),
        }
        if item not in established:
            established.append(item)


def collect_process(pid, proc_root="/proc", users=None, fs=None, net=None,
                    btime=None, clk_tck=None):
    """Collect one process; returns None if it vanished."""
    fs = fs or RealFS()
    users = users or {}
    base = os.path.join(proc_root, str(pid))
    unreadable = []

    def rd(field, fn):
        try:
            return fn()
        except FileNotFoundError:
            return None
        except OSError:
            if field not in unreadable:
                unreadable.append(field)
            return None

    def text(name):
        return fs.read_bytes(os.path.join(base, name)).decode("utf-8", "replace")

    # stat
    name = state = None
    ppid = threads = start_ticks = None
    raw = rd("stat", lambda: text("stat"))
    if raw is None and "stat" not in unreadable:
        return None
    if raw:
        lp, rp = raw.find("("), raw.rfind(")")
        if lp >= 0 and rp > lp:
            name = raw[lp + 1:rp]
            rest = raw[rp + 1:].split()
            try:
                state = rest[0]
                ppid = int(rest[1])
                threads = int(rest[17])
                start_ticks = int(rest[19])
            except (IndexError, ValueError):
                pass
    # status
    uid = None
    caps = None
    nnp = seccomp = None
    status = {}
    st = rd("status", lambda: text("status"))
    if st:
        status = _parse_kv(st)
        name = status.get("Name") or name
        try:
            uid = int(status["Uid"].split()[0])
        except (KeyError, ValueError, IndexError):
            pass
        if "CapEff" in status:
            caps = decode_caps(status["CapEff"])
        if status.get("NoNewPrivs", "").isdigit():
            nnp = status["NoNewPrivs"] == "1"
        if status.get("Seccomp", "").isdigit():
            seccomp = int(status["Seccomp"])
    # cmdline
    cmdline = None
    cl = rd("cmdline", lambda: fs.read_bytes(os.path.join(base, "cmdline")))
    if cl is not None:
        cmdline = [p.decode("utf-8", "replace") for p in cl.split(b"\0") if p]
    # exe
    exe_raw = exe = None
    exe_missing = False
    try:
        exe_raw = fs.readlink(os.path.join(base, "exe"))
    except FileNotFoundError:
        exe_missing = True
    except OSError:
        unreadable.append("exe")
    exe_deleted = exe_memfd = False
    if exe_raw:
        exe_memfd = exe_raw.startswith("/memfd:")
        exe_deleted = exe_raw.endswith(" (deleted)")
        exe = exe_raw[:-len(" (deleted)")] if exe_deleted else exe_raw
    # cwd
    cwd = rd("cwd", lambda: fs.readlink(os.path.join(base, "cwd")))
    if cwd and cwd.endswith(" (deleted)"):
        cwd = cwd[:-len(" (deleted)")]

    kernel = False
    if state != "Z" and exe is None and cmdline is not None and not cmdline:
        kernel = (pid == 2 or ppid == 2 or status.get("Kthread") == "1"
                  or ("VmSize" not in status and bool(status)))

    # sockets via fd inodes
    listening, established = [], []
    if not kernel:
        def sockets():
            fddir = os.path.join(base, "fd")
            for n, fd in enumerate(fs.listdir(fddir)):
                if n >= MAX_FDS:
                    break
                try:
                    target = fs.readlink(os.path.join(fddir, fd))
                except OSError:
                    continue
                if target.startswith("socket:[") and target.endswith("]") and net is not None:
                    try:
                        entry = net.get(int(target[8:-1]))
                    except ValueError:
                        entry = None
                    if entry:
                        _classify_socket(entry, listening, established)
            return True
        rd("fd", sockets)
    # maps
    maps_tmp = []
    if not kernel:
        mp = rd("maps", lambda: text("maps"))
        for line in (mp or "").splitlines():
            parts = line.split(None, 5)
            if len(parts) == 6:
                p = parts[5]
                if p.endswith(" (deleted)"):
                    p = p[:-len(" (deleted)")]
                if is_tmp(p) and p not in maps_tmp and p != exe and len(maps_tmp) < MAX_MAPS:
                    maps_tmp.append(p)
    # environ: presence of LD_PRELOAD only; values are never kept
    ld_preload = None
    if not kernel:
        env = rd("environ", lambda: fs.read_bytes(os.path.join(base, "environ")))
        if env is not None:
            ld_preload = any(e.startswith(b"LD_PRELOAD=") and len(e) > 11 for e in env.split(b"\0"))
    if kernel:
        unreadable = [u for u in unreadable if u in ("stat", "status", "cmdline")]

    start_time = None
    if start_ticks is not None and btime is not None and clk_tck:
        start_time = int(btime + start_ticks / float(clk_tck))
    user, home = users.get(uid, (None, None)) if uid is not None else (None, None)
    if user is None and uid is not None:
        user = str(uid)
    return {
        "pid": pid, "ppid": ppid, "name": name or "?", "cmdline": cmdline,
        "exe": exe, "exe_raw": exe_raw, "exe_deleted": exe_deleted, "exe_memfd": exe_memfd,
        "exe_category": "kernel" if kernel else categorize_exe(exe, exe_deleted, exe_memfd),
        "cwd": cwd, "uid": uid, "user": user, "home": home, "state": state,
        "start_time": start_time, "threads": threads,
        "caps": caps, "no_new_privs": nnp, "seccomp": seccomp,
        "listening": listening, "established": established,
        "maps_tmp": maps_tmp, "ld_preload": ld_preload,
        "kernel_thread": kernel, "unreadable": unreadable,
    }


def read_btime(proc_root, fs):
    try:
        for line in fs.read_bytes(os.path.join(proc_root, "stat")).decode().splitlines():
            if line.startswith("btime "):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def list_pids(proc_root="/proc", fs=None):
    fs = fs or RealFS()
    try:
        return sorted(int(n) for n in fs.listdir(proc_root) if n.isdigit())
    except OSError:
        return []


def make_context(proc_root="/proc", passwd_path="/etc/passwd", fs=None, clk_tck=None):
    fs = fs or RealFS()
    if clk_tck is None:
        try:
            clk_tck = os.sysconf("SC_CLK_TCK")
        except (ValueError, OSError, AttributeError):
            clk_tck = 100
    return {
        "proc_root": proc_root, "fs": fs, "users": load_passwd(passwd_path),
        "net": NetTable(proc_root, fs), "btime": read_btime(proc_root, fs),
        "clk_tck": clk_tck,
    }


def collect_one(pid, ctx):
    return collect_process(pid, ctx["proc_root"], ctx["users"], ctx["fs"],
                           ctx["net"], ctx["btime"], ctx["clk_tck"])


def collect_all(proc_root="/proc", passwd_path="/etc/passwd", fs=None, clk_tck=None):
    ctx = make_context(proc_root, passwd_path, fs, clk_tck)
    out = []
    for pid in list_pids(proc_root, ctx["fs"]):
        p = collect_one(pid, ctx)
        if p is not None:
            out.append(p)
    return out
