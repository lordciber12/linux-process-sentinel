"""EN/ES string tables. Keys must stay in parity (tested)."""
from __future__ import annotations

STRINGS = {
    "en": {
        "level.HIGH": "HIGH", "level.MEDIUM": "MEDIUM", "level.LOW": "LOW",
        "level.HIGH.meaning": "strong suspicious indicators, review manually",
        "level.MEDIUM.meaning": "some indicators worth a look",
        "level.LOW.meaning": "no notable indicators found",
        "conf.low": "low", "conf.medium": "medium", "conf.high": "high",
        "badge.unknown": "Unknown",
        "badge.unknown.meaning": "insufficient evidence; this is not a danger signal",
        "col.pid": "PID", "col.user": "USER", "col.level": "LEVEL", "col.score": "SCORE",
        "col.conf": "CONF", "col.name": "NAME", "col.reason": "TOP REASON",
        "summary.line": "High: {high}  Medium: {medium}  Low: {low}  Unknown: {unknown}  Total: {total}  ({ms} ms)",
        "notes.readonly": "Read-only tool: it never kills processes, blocks accounts or modifies the system. "
                          "HIGH means strong suspicious indicators to review manually; it is not a verdict. "
                          "Findings describe this machine at scan time only.",
        "unreadable.some": "Unreadable fields (lower confidence): {fields}",
        "show.process": "Process", "show.user": "User", "show.exe": "Executable",
        "show.cmdline": "Command line", "show.cwd": "Working dir", "show.state": "State",
        "show.threads": "Threads", "show.caps": "Dangerous capabilities", "show.listening": "Listening",
        "show.established": "Connections", "show.provenance": "Provenance",
        "show.persistence": "Persistence", "show.reasons": "Reasons", "show.verified": "Verified",
        "show.confidence": "Confidence", "show.none": "none", "show.unreadable": "unreadable",
        "show.kernel": "kernel thread",
        "err.nopid": "Process {pid} not found.",
        "err.badpid": "Invalid PID: {pid}",
        "prov.owned.match": "owned by package {pkg} ({mgr}), hash matches package manifest",
        "prov.owned.mismatch": "owned by package {pkg} ({mgr}), hash does NOT match package manifest",
        "prov.owned.nomanifest": "owned by package {pkg} ({mgr}), no hash manifest available to compare",
        "prov.owned.unchecked": "owned by package {pkg} ({mgr}), hash not checked",
        "prov.notowned": "not owned by any installed package",
        "prov.unknown": "unknown (no package database could be consulted or no executable path)",
        "cat.system": "system directory", "cat.home": "home directory", "cat.hidden": "hidden dir in home",
        "cat.tmp": "temporary directory", "cat.deleted": "deleted file", "cat.memfd": "memory file (memfd)",
        "cat.opt": "/opt", "cat.other": "other location", "cat.unknown": "unknown", "cat.kernel": "kernel thread",
    },
    "es": {
        "level.HIGH": "ALTO", "level.MEDIUM": "MEDIO", "level.LOW": "BAJO",
        "level.HIGH.meaning": "indicadores sospechosos fuertes, revisar manualmente",
        "level.MEDIUM.meaning": "algunos indicadores que conviene revisar",
        "level.LOW.meaning": "no se encontraron indicadores notables",
        "conf.low": "baja", "conf.medium": "media", "conf.high": "alta",
        "badge.unknown": "Desconocido",
        "badge.unknown.meaning": "evidencia insuficiente; no es una señal de peligro",
        "col.pid": "PID", "col.user": "USUARIO", "col.level": "NIVEL", "col.score": "PUNTOS",
        "col.conf": "CONF", "col.name": "NOMBRE", "col.reason": "RAZÓN PRINCIPAL",
        "summary.line": "Alto: {high}  Medio: {medium}  Bajo: {low}  Desconocido: {unknown}  Total: {total}  ({ms} ms)",
        "notes.readonly": "Herramienta de solo lectura: nunca mata procesos, bloquea cuentas ni modifica el sistema. "
                          "ALTO significa indicadores sospechosos fuertes para revisar manualmente; no es un veredicto. "
                          "Los resultados describen esta máquina solo en el momento del escaneo.",
        "unreadable.some": "Campos ilegibles (menor confianza): {fields}",
        "show.process": "Proceso", "show.user": "Usuario", "show.exe": "Ejecutable",
        "show.cmdline": "Línea de comandos", "show.cwd": "Directorio actual", "show.state": "Estado",
        "show.threads": "Hilos", "show.caps": "Capacidades peligrosas", "show.listening": "Escuchando",
        "show.established": "Conexiones", "show.provenance": "Procedencia",
        "show.persistence": "Persistencia", "show.reasons": "Razones", "show.verified": "Verificado",
        "show.confidence": "Confianza", "show.none": "ninguno", "show.unreadable": "ilegible",
        "show.kernel": "hilo del kernel",
        "err.nopid": "Proceso {pid} no encontrado.",
        "err.badpid": "PID inválido: {pid}",
        "prov.owned.match": "pertenece al paquete {pkg} ({mgr}), el hash coincide con el manifiesto del paquete",
        "prov.owned.mismatch": "pertenece al paquete {pkg} ({mgr}), el hash NO coincide con el manifiesto del paquete",
        "prov.owned.nomanifest": "pertenece al paquete {pkg} ({mgr}), no hay manifiesto de hashes para comparar",
        "prov.owned.unchecked": "pertenece al paquete {pkg} ({mgr}), hash no comprobado",
        "prov.notowned": "no pertenece a ningún paquete instalado",
        "prov.unknown": "desconocido (no se pudo consultar ninguna base de paquetes o no hay ruta del ejecutable)",
        "cat.system": "directorio del sistema", "cat.home": "directorio personal", "cat.hidden": "directorio oculto en home",
        "cat.tmp": "directorio temporal", "cat.deleted": "archivo borrado", "cat.memfd": "archivo en memoria (memfd)",
        "cat.opt": "/opt", "cat.other": "otra ubicación", "cat.unknown": "desconocida", "cat.kernel": "hilo del kernel",
    },
}


def t(lang, key, **kw):
    table = STRINGS.get(lang) or STRINGS["en"]
    s = table.get(key) or STRINGS["en"].get(key, key)
    return s.format(**kw) if kw else s


def both(key, **kw):
    return {lang: t(lang, key, **kw) for lang in ("en", "es")}
