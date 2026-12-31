"""Synthetic fake /proc, dpkg and persistence trees built at test time."""
import hashlib
import os
import tempfile

from process_sentinel.collector import RealFS
from process_sentinel.persistence import PersistenceIndex, PersistenceRoots
from process_sentinel.provenance import Provenance


def md5(data):
    return hashlib.md5(data).hexdigest()


def w(path, data="", mode="w"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as fh:
        fh.write(data)


def net_line(n, local, remote, state, inode):
    return "  %d: %s %s %s 00000000:00000000 00:00000000 00000000  1000        0 %d 1 0\n" % (
        n, local, remote, state, inode)


HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


class DenyFS(RealFS):
    """Real filesystem access that raises PermissionError for chosen path fragments."""

    def __init__(self, deny):
        self.deny = deny

    def _chk(self, path):
        if any(d in path for d in self.deny):
            raise PermissionError(13, "denied", path)

    def readlink(self, path):
        self._chk(path)
        return RealFS.readlink(self, path)

    def read_bytes(self, path):
        self._chk(path)
        return RealFS.read_bytes(self, path)

    def listdir(self, path):
        self._chk(path)
        return RealFS.listdir(self, path)


class Env(object):
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.proc = os.path.join(self.root, "proc")
        self.fsroot = os.path.join(self.root, "fsroot")
        self.dpkg = os.path.join(self.root, "dpkg")
        self.passwd = os.path.join(self.root, "passwd")
        self.home = os.path.join(self.root, "home")
        self.sd = os.path.join(self.root, "etc", "systemd", "system")
        self.cron = os.path.join(self.root, "etc", "cron.d")
        for d in (self.proc, self.fsroot, self.dpkg, self.sd, self.cron):
            os.makedirs(d)
        w(self.passwd, "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
                       "bob:x:1001:1001::/home/bob:/bin/bash\n")
        w(os.path.join(self.proc, "stat"), "cpu 1 2 3\nbtime 1700000000\n")
        self.nets = {"tcp": [], "tcp6": [], "udp": [], "udp6": []}
        self.build()

    def close(self):
        self.tmp.cleanup()

    def proc_add(self, pid, name, exe=None, cmdline=None, uid=1000, ppid=1, state="S",
                 caps="0000000000000000", maps="", environ=b"", sockets=(), kernel=False, cwd="/"):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(os.path.join(d, "fd"))
        rest = "%s %d %d %d 0 -1 4194560 0 0 0 0 1 1 0 0 20 0 3 0 12345 100 100" % (state, ppid, pid, pid)
        w(os.path.join(d, "stat"), "%d (%s) %s\n" % (pid, name, rest))
        status = "Name:\t%s\nState:\t%s (x)\nUid:\t%d\t%d\t%d\t%d\nCapEff:\t%s\nNoNewPrivs:\t0\nSeccomp:\t0\n" % (
            name, state, uid, uid, uid, uid, caps)
        if not kernel:
            status += "VmSize:\t100 kB\n"
        w(os.path.join(d, "status"), status)
        w(os.path.join(d, "cmdline"), b"\0".join(c.encode() for c in (cmdline or [])) + (b"\0" if cmdline else b""), "wb")
        if exe:
            os.symlink(exe, os.path.join(d, "exe"))
        if not kernel:
            os.symlink(cwd, os.path.join(d, "cwd"))
        w(os.path.join(d, "maps"), maps)
        w(os.path.join(d, "environ"), environ, "wb")
        for i, inode in enumerate(sockets):
            os.symlink("socket:[%d]" % inode, os.path.join(d, "fd", str(3 + i)))
        return d

    def net(self, proto, local, remote, state, inode):
        self.nets[proto].append(net_line(len(self.nets[proto]), local, remote, state, inode))

    def write_nets(self):
        for proto, lines in self.nets.items():
            w(os.path.join(self.proc, "net", proto), HEADER + "".join(lines))

    def build(self):
        # 100: benign package-owned process, md5 matches
        good = b"good-binary"
        w(os.path.join(self.fsroot, "usr/bin/goodapp"), good, "wb")
        w(os.path.join(self.dpkg, "goodpkg.list"), "/usr\n/usr/bin\n/usr/bin/goodapp\n")
        w(os.path.join(self.dpkg, "goodpkg.md5sums"), "%s  usr/bin/goodapp\n" % md5(good))
        self.proc_add(100, "goodapp", "/usr/bin/goodapp", ["/usr/bin/goodapp", "--serve"], uid=0,
                      sockets=[9001])
        self.net("tcp", "0100007F:1F90", "00000000:0000", "0A", 9001)  # 127.0.0.1:8080 listen
        # 150: package-owned but contents differ from manifest
        w(os.path.join(self.fsroot, "usr/bin/tampered"), b"changed", "wb")
        w(os.path.join(self.dpkg, "badpkg.list"), "/usr/bin/tampered\n")
        w(os.path.join(self.dpkg, "badpkg.md5sums"), "%s  usr/bin/tampered\n" % md5(b"original"))
        self.proc_add(150, "tampered", "/usr/bin/tampered", ["/usr/bin/tampered"], uid=0)
        # 200: from /tmp, deleted exe, maps from /tmp
        self.proc_add(200, "payload", "/tmp/.x/payload (deleted)", ["/tmp/.x/payload"], uid=1001,
                      maps="7f00-7f01 r-xp 0 00:00 0 /tmp/libx.so\n")
        # 300: hidden-dir home binary, listens on 0.0.0.0, public connection, LD_PRELOAD
        self.proc_add(300, "srv", "/home/bob/.hidden/srv", ["/home/bob/.hidden/srv"], uid=1001,
                      sockets=[9002, 9003], environ=b"PATH=/bin\0LD_PRELOAD=/secret/value.so\0")
        self.net("tcp", "00000000:115C", "00000000:0000", "0A", 9002)
        self.net("tcp", "0501A8C0:C350", "08080808:01BB", "01", 9003)
        w(os.path.join(self.home, "bob", ".bashrc"), "# comment /home/bob/.hidden/srv\nexport A=1\n/home/bob/.hidden/srv &\n")
        # 2 + 400: kernel threads
        self.proc_add(2, "kthreadd", None, None, uid=0, ppid=0, kernel=True)
        self.proc_add(400, "kworker/0:1", None, None, uid=0, ppid=2, kernel=True)
        # 500: used for the unreadable-fields test (readable in the base snapshot)
        self.proc_add(500, "other", "/opt/app/other", ["/opt/app/other"], uid=1000)
        # 600: root with exe in /home
        self.proc_add(600, "roottool", "/home/alice/roottool", ["/home/alice/roottool"], uid=0)
        # 700: /opt app, not package-owned, nothing else wrong
        self.proc_add(700, "optapp", "/opt/vendor/optapp", ["/opt/vendor/optapp"], uid=1000)
        # 800: bracketed kernel-like name with a package-owned exe
        self.proc_add(800, "kworker", "/usr/bin/evil", ["[kworker/0:0]"], uid=1000)
        w(os.path.join(self.dpkg, "evilpkg.list"), "/usr/bin/evil\n")
        w(os.path.join(self.sd, "bad.service"), "[Service]\nExecStart=/home/bob/.hidden/srv\nDescription=/home/bob/.hidden/srv\n")
        w(os.path.join(self.cron, "job"), "* * * * * root /tmp/.x/payload\n")
        w(os.path.join(self.proc, "300", "cgroup"), "0::/system.slice/bad.service\n")
        self.write_nets()

    def provenance(self):
        return Provenance(dpkg_info=self.dpkg, pacman_local=os.path.join(self.root, "nopacman"),
                          fs_root=self.fsroot, which=lambda n: None)

    def persistence(self):
        roots = PersistenceRoots(systemd_dirs=[self.sd], cron_paths=[self.cron, os.path.join(self.root, "crontab")],
                                 rc_local=[os.path.join(self.root, "rc.local")], autostart_dirs=[],
                                 home_dirs=[os.path.join(self.home, "bob"), os.path.join(self.home, "alice")],
                                 proc_root=self.proc)
        return PersistenceIndex(roots)

    def snapshot(self, fs=None):
        from process_sentinel import api
        return api.build_snapshot(proc_root=self.proc, passwd_path=self.passwd, provenance=self.provenance(),
                                  persistence=self.persistence(), fs=fs, clk_tck=100)
