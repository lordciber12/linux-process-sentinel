"""Pure path classification helpers shared by collector and scoring."""
from __future__ import annotations

TMP_PREFIXES = ("/tmp", "/dev/shm", "/var/tmp")
SYSTEM_PREFIXES = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
OPT_PREFIXES = ("/opt",)


def under(path, prefix):
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def is_tmp(path):
    return bool(path) and any(under(path, p) for p in TMP_PREFIXES)


def is_system(path):
    return bool(path) and any(under(path, p) for p in SYSTEM_PREFIXES)


def is_opt(path):
    return bool(path) and any(under(path, p) for p in OPT_PREFIXES)


def is_home(path):
    return bool(path) and (under(path, "/home") or under(path, "/root"))


def is_hidden_home(path):
    """Hidden (dot) directory component below a home directory."""
    if not is_home(path):
        return False
    parts = path.split("/")[:-1]  # directories only
    rest = parts[3:] if under(path, "/home") else parts[2:]
    return any(p.startswith(".") and p not in (".", "..") for p in rest)


def is_user_writable(path):
    return is_tmp(path) or is_home(path)


def categorize_exe(path, deleted=False, memfd=False):
    if memfd:
        return "memfd"
    if deleted:
        return "deleted"
    if not path:
        return "unknown"
    if is_tmp(path):
        return "tmp"
    if is_hidden_home(path):
        return "hidden"
    if is_home(path):
        return "home"
    if is_system(path):
        return "system"
    if is_opt(path):
        return "opt"
    return "other"
