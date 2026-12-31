# Security policy / Política de seguridad

## Scope / Alcance

Linux Process Sentinel is a read-only tool. It binds to `127.0.0.1` only, answers `GET` only, validates the `Host` header and serves a strict Content-Security-Policy. Reports are welcome about, for example:

- any way to make it modify the system, run a command or signal a process;
- cross-site scripting through process names, command lines or paths;
- any way to reach the server from another host or from a web page on another origin (including DNS rebinding);
- leaking environment variable values or other secrets.

## Reporting / Cómo reportar

Please use GitHub's **private vulnerability reporting** on the repository's *Security* tab (if it is enabled), or open an issue that contains **no exploit details or private data** and ask for a private channel. Do not post secrets, real process listings or command lines from your machine in public issues.

Por favor usa el **reporte privado de vulnerabilidades** de GitHub (pestaña *Security*, si está activado) o abre un issue **sin detalles del exploit ni datos privados** pidiendo un canal privado.

## Not vulnerabilities / No son vulnerabilidades

- A false positive or false negative of a heuristic (please open a normal issue).
- Command lines showing secrets: they are shown to the local user who runs the tool by design; exports contain what you see.

## Supported versions

Only the current `main` branch. There is no packaged release yet.
