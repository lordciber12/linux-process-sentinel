"""Pure scoring: (collector dict, provenance dict, persistence refs) -> verdict.

Levels: HIGH >= 50, MEDIUM >= 20, otherwise LOW. HIGH means "strong suspicious
indicators, review manually". "Unknown" is a separate flag (insufficient
evidence), not a danger level.
"""
from __future__ import annotations

import re

from .pathutil import is_hidden_home, is_home, is_opt, is_system, is_tmp, is_user_writable

HIGH_AT = 50
MEDIUM_AT = 20
W_HIGH, W_MEDIUM, W_UNKNOWN_PATH, W_REDUCE = 50, 20, 15, -30
CONF_FIELDS = 9  # 8 /proc fields + package provenance


def _b(en, es):
    return {"en": en, "es": es}


class Rule(object):
    def __init__(self, rule_id, weight, title, verified, templates, check):
        self.id = rule_id
        self.weight = weight
        self.title = title
        self.verified = verified
        self.templates = templates  # {"en": "...{x}...", "es": "..."}
        self.check = check  # (proc, prov, pers) -> None | (params, evidence[, weight])

    def render(self, params):
        out = {}
        for lang, tpl in self.templates.items():
            p = {k: (v[lang] if isinstance(v, dict) else v) for k, v in params.items()}
            out[lang] = tpl.format(**p)
        return out


def _status(prov):
    return (prov or {}).get("status", "unknown")


def _exe(p):
    return p.get("exe")


def _c_deleted(p, prov, pers):
    if not p.get("exe_deleted"):
        return None
    memfd = p.get("exe_memfd")
    kind = _b("in-memory file (memfd)", "archivo en memoria (memfd)") if memfd else \
        _b("file deleted from disk", "archivo borrado del disco")
    ev = [{"path": p.get("exe_raw")}]
    weight = W_HIGH
    if _status(prov) == "owned" and is_system(_exe(p)) and not memfd:
        weight = 10  # typical right after a package upgrade
    return {"kind": kind, "path": p.get("exe")}, ev, weight


def _c_tmp(p, prov, pers):
    e = _exe(p)
    return ({"path": e}, [{"path": e}]) if is_tmp(e) else None


def _c_hidden(p, prov, pers):
    e = _exe(p)
    return ({"path": e}, [{"path": e}]) if is_hidden_home(e) else None


def _c_notowned(p, prov, pers):
    e = _exe(p)
    if _status(prov) == "not-owned" and e and not is_system(e):
        return {"path": e}, [{"path": e}]
    return None


def _c_mismatch(p, prov, pers):
    if _status(prov) == "owned" and prov.get("hash_check") == "mismatch":
        return ({"path": _exe(p), "pkg": prov["package"], "mgr": prov["manager"]},
                [{"path": _exe(p), "package": prov["package"]}])
    return None


def _c_verified(p, prov, pers):
    if _status(prov) == "owned" and prov.get("hash_check") == "verified-match":
        return ({"path": _exe(p), "pkg": prov["package"], "mgr": prov["manager"]},
                [{"path": _exe(p), "package": prov["package"]}])
    return None


def _c_listen_all(p, prov, pers):
    if _status(prov) != "not-owned":
        return None
    socks = [s for s in p.get("listening", []) if s["bind"] == "all"]
    if not socks:
        return None
    ports = ", ".join("%s/%d" % (s["proto"], s["port"]) for s in socks)
    return {"ports": ports, "path": _exe(p)}, [{"port": s["port"], "proto": s["proto"], "addr": s["addr"]} for s in socks]


def _c_public(p, prov, pers):
    e = _exe(p)
    if not (is_tmp(e) or is_home(e)):
        return None
    conns = [c for c in p.get("established", []) if c["scope"] == "public"]
    if not conns:
        return None
    first = "%s:%d" % (conns[0]["remote_addr"], conns[0]["remote_port"])
    return ({"remote": first, "path": e},
            [{"remote": "%s:%d" % (c["remote_addr"], c["remote_port"]), "port": c["remote_port"]} for c in conns])


def _c_caps(p, prov, pers):
    flags = (p.get("caps") or {}).get("flags") or []
    uid = p.get("uid")
    if flags and uid not in (0, None) and _status(prov) == "not-owned":
        return {"caps": ", ".join(flags)}, [{"caps": flags}]
    return None


def _c_root_writable(p, prov, pers):
    e = _exe(p)
    if p.get("uid") == 0 and is_user_writable(e):
        return {"path": e}, [{"path": e}]
    return None


def _c_persist(p, prov, pers):
    if not is_user_writable(_exe(p)):
        return None
    refs = [r for r in (pers or []) if r["kind"] != "cgroup-unit" or r.get("path")]
    if not refs:
        return None
    r = refs[0]
    where = r["path"] or r.get("unit")
    line = r["line"] if r["line"] is not None else "-"
    return ({"where": where, "line": line, "path": _exe(p)},
            [{"path": x["path"], "line": x["line"], "unit": x.get("unit")} for x in refs])


def _c_preload(p, prov, pers):
    return ({}, [{}]) if p.get("ld_preload") else None


def _c_maps(p, prov, pers):
    m = p.get("maps_tmp") or []
    if not m:
        return None
    return {"path": m[0], "count": len(m)}, [{"path": x} for x in m]


def _c_fake_kernel(p, prov, pers):
    if p.get("kernel_thread") or not _exe(p):
        return None
    cl = p.get("cmdline") or []
    label = cl[0].strip() if cl else (p.get("name") or "")
    if not re.fullmatch(r"\[.+\]", label):
        label = p.get("name") or ""
    if re.fullmatch(r"\[.+\]", label):
        return {"label": label, "path": _exe(p)}, [{"path": _exe(p), "name": label}]
    return None


RULES = [
    Rule("exe_deleted", W_HIGH,
         _b("Executable is deleted or memory-backed", "El ejecutable está borrado o en memoria"),
         _b("Read the /proc/PID/exe link and checked for a deleted or memfd target",
            "Se leyó el enlace /proc/PID/exe y se buscó un destino borrado o memfd"),
         _b("Running from {kind}: {path}", "Se ejecuta desde {kind}: {path}"), _c_deleted),
    Rule("exe_in_tmp", W_HIGH,
         _b("Executable under a temporary directory", "Ejecutable en un directorio temporal"),
         _b("Checked whether the exe path is under /tmp, /dev/shm or /var/tmp",
            "Se comprobó si la ruta del exe está bajo /tmp, /dev/shm o /var/tmp"),
         _b("Executable path is in a temporary directory: {path}",
            "La ruta del ejecutable está en un directorio temporal: {path}"), _c_tmp),
    Rule("exe_hidden_home_dir", W_MEDIUM,
         _b("Executable inside a hidden directory in a home", "Ejecutable en un directorio oculto dentro de un home"),
         _b("Checked the exe path for a dot-directory below /home or /root",
            "Se buscó un directorio oculto (con punto) bajo /home o /root en la ruta del exe"),
         _b("Executable is in a hidden directory under a home: {path}",
            "El ejecutable está en un directorio oculto dentro de un home: {path}"), _c_hidden),
    Rule("not_package_owned_outside_system", W_UNKNOWN_PATH,
         _b("Not owned by a package and outside system directories",
            "No pertenece a ningún paquete y está fuera de los directorios del sistema"),
         _b("Looked up the exe path in the dpkg/pacman/rpm databases and checked the directory",
            "Se buscó la ruta del exe en las bases dpkg/pacman/rpm y se comprobó el directorio"),
         _b("Not owned by any installed package and located outside system directories: {path}",
            "No pertenece a ningún paquete instalado y está fuera de los directorios del sistema: {path}"),
         _c_notowned),
    Rule("package_hash_mismatch", W_HIGH,
         _b("Hash differs from the package manifest", "El hash difiere del manifiesto del paquete"),
         _b("Computed the MD5 of the exe file and compared it with the package md5sums manifest",
            "Se calculó el MD5 del exe y se comparó con el manifiesto md5sums del paquete"),
         _b("{path} is owned by package {pkg} ({mgr}) but its hash does NOT match the package manifest",
            "{path} pertenece al paquete {pkg} ({mgr}) pero su hash NO coincide con el manifiesto del paquete"),
         _c_mismatch),
    Rule("package_hash_verified", W_REDUCE,
         _b("Owned by a package and hash matches (reduces score)",
            "Pertenece a un paquete y el hash coincide (reduce la puntuación)"),
         _b("Computed the MD5 of the exe file and compared it with the package md5sums manifest",
            "Se calculó el MD5 del exe y se comparó con el manifiesto md5sums del paquete"),
         _b("{path}: owned by package {pkg} ({mgr}), hash matches package manifest",
            "{path}: pertenece al paquete {pkg} ({mgr}), el hash coincide con el manifiesto del paquete"),
         _c_verified),
    Rule("listens_all_non_package", W_MEDIUM,
         _b("Listens on all interfaces from a non-package binary",
            "Escucha en todas las interfaces desde un binario que no es de un paquete"),
         _b("Mapped the process socket inodes to /proc/net/tcp,udp and checked for 0.0.0.0 / :: binds",
            "Se relacionaron los inodos de sockets con /proc/net/tcp,udp y se buscaron enlaces a 0.0.0.0 / ::"),
         _b("Listening on all interfaces ({ports}) from {path}, which is not owned by a package",
            "Escucha en todas las interfaces ({ports}) desde {path}, que no pertenece a un paquete"),
         _c_listen_all),
    Rule("public_conn_from_tmp_home", W_MEDIUM,
         _b("Connection to a public IP from a tmp/home binary",
            "Conexión a una IP pública desde un binario en tmp/home"),
         _b("Mapped the process socket inodes to established connections and classified remote IPs",
            "Se relacionaron los inodos de sockets con conexiones establecidas y se clasificaron las IP remotas"),
         _b("Established connection to public address {remote} from {path}",
            "Conexión establecida a la dirección pública {remote} desde {path}"), _c_public),
    Rule("dangerous_caps_non_package", W_MEDIUM,
         _b("Dangerous capabilities on a non-root, non-package process",
            "Capacidades peligrosas en un proceso no root y que no es de un paquete"),
         _b("Decoded CapEff from /proc/PID/status", "Se decodificó CapEff de /proc/PID/status"),
         _b("Effective capabilities: {caps}", "Capacidades efectivas: {caps}"), _c_caps),
    Rule("root_exe_user_writable", W_HIGH,
         _b("Root process with executable in a user-writable directory",
            "Proceso root con ejecutable en un directorio escribible por usuarios"),
         _b("Compared the process UID with the exe path (/tmp, /dev/shm, /var/tmp, /home, /root)",
            "Se comparó el UID del proceso con la ruta del exe (/tmp, /dev/shm, /var/tmp, /home, /root)"),
         _b("Runs as root from a user-writable location: {path}",
            "Se ejecuta como root desde una ubicación escribible por usuarios: {path}"), _c_root_writable),
    Rule("persistence_user_writable", W_MEDIUM,
         _b("Persistence reference for a binary in a user-writable path",
            "Referencia de persistencia a un binario en una ruta escribible por usuarios"),
         _b("Searched systemd units, cron, rc.local, autostart and shell startup files",
            "Se buscó en unidades systemd, cron, rc.local, autostart y archivos de inicio del shell"),
         _b("Referenced in {where} line {line} (executable: {path})",
            "Referenciado en {where} línea {line} (ejecutable: {path})"), _c_persist),
    Rule("ld_preload_present", W_MEDIUM,
         _b("LD_PRELOAD is set", "LD_PRELOAD está definido"),
         _b("Checked only for the presence of LD_PRELOAD in the environment; the value is never read or shown",
            "Solo se comprobó la presencia de LD_PRELOAD en el entorno; el valor nunca se lee ni se muestra"),
         _b("LD_PRELOAD is present in the process environment (value not shown)",
            "LD_PRELOAD está presente en el entorno del proceso (valor no mostrado)"), _c_preload),
    Rule("maps_from_tmp", W_MEDIUM,
         _b("Memory maps files from a temporary directory",
            "Mapea en memoria archivos de un directorio temporal"),
         _b("Scanned /proc/PID/maps for paths under /tmp, /dev/shm or /var/tmp",
            "Se examinó /proc/PID/maps buscando rutas bajo /tmp, /dev/shm o /var/tmp"),
         _b("Maps {count} file(s) from temporary directories, e.g. {path}",
            "Mapea {count} archivo(s) de directorios temporales, p. ej. {path}"), _c_maps),
    Rule("fake_kernel_thread_name", W_MEDIUM,
         _b("Kernel-thread-like name but it has an executable",
            "Nombre parecido a un hilo del kernel pero tiene ejecutable"),
         _b("Compared the bracketed name with the existence of an exe link",
            "Se comparó el nombre entre corchetes con la existencia de un enlace exe"),
         _b("Name {label} looks like a kernel thread but it runs {path}",
            "El nombre {label} parece un hilo del kernel pero ejecuta {path}"), _c_fake_kernel),
]
RULES_BY_ID = dict((r.id, r) for r in RULES)


def level_for(score):
    return "HIGH" if score >= HIGH_AT else "MEDIUM" if score >= MEDIUM_AT else "LOW"


def confidence_for(proc, prov):
    if proc.get("kernel_thread"):
        return "high"
    missing = len(set(proc.get("unreadable") or []))
    if _status(prov) == "unknown":
        missing += 1
    cov = 1.0 - float(missing) / CONF_FIELDS
    return "high" if cov >= 0.85 else "medium" if cov >= 0.55 else "low"


def score_process(proc, prov, pers):
    """Return {level, score, confidence, unknown, reasons, unreadable}."""
    conf = confidence_for(proc, prov)
    if proc.get("kernel_thread"):
        return {"level": "LOW", "score": 0, "confidence": conf, "unknown": False,
                "reasons": [], "unreadable": []}
    reasons, total = [], 0
    for rule in RULES:
        hit = rule.check(proc, prov, pers)
        if not hit:
            continue
        params, evidence = hit[0], hit[1]
        weight = hit[2] if len(hit) > 2 else rule.weight
        total += weight
        reasons.append({"rule": rule.id, "weight": weight, "title": rule.title,
                        "text": rule.render(params), "verified": rule.verified,
                        "evidence": evidence})
    score = max(0, min(100, total))
    level = level_for(score)
    fired = set(r["rule"] for r in reasons)
    unknown = level == "LOW" and ("not_package_owned_outside_system" in fired or conf == "low")
    return {"level": level, "score": score, "confidence": conf, "unknown": unknown,
            "reasons": reasons, "unreadable": sorted(set(proc.get("unreadable") or []))}
