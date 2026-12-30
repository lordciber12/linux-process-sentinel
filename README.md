<p align="center"><img src="assets/banner.svg" alt="Linux Process Sentinel" width="100%"></p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-22d3ee">
  <img alt="Python 3.8+" src="https://img.shields.io/badge/python-3.8%2B-a78bfa">
  <img alt="Linux" src="https://img.shields.io/badge/platform-Linux-22d3ee">
  <img alt="Read-only" src="https://img.shields.io/badge/mode-read--only-a78bfa">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-22d3ee">
</p>

**English** · [Español](#español)

# Linux Process Sentinel

A free, open-source (MIT), **read-only** viewer that reads `/proc` on your Linux machine and gives every process a risk **hint** (LOW / MEDIUM / HIGH), a confidence level, and the verifiable reasons behind it. When there is not enough evidence it shows a separate neutral **Unknown** badge, which is *not* a danger signal. It runs a small web page on `127.0.0.1` only. Python standard library only: no network calls, no telemetry, no CDN, no external fonts.

> **Read-only. Never kills processes or changes your system. A risk level is a hint, not a verdict.**
> This tool never proves a process safe or malicious. It only lists indicators you can check yourself.

## Download / Descargar

[![Download ZIP / Descargar ZIP](https://img.shields.io/badge/%E2%AC%87%20Download%20ZIP%20%2F%20Descargar%20ZIP-main-22d3ee?style=for-the-badge)](https://github.com/lordciber12/linux-process-sentinel/archive/refs/heads/main.zip)

Direct link: <https://github.com/lordciber12/linux-process-sentinel/archive/refs/heads/main.zip>

(There is no packaged release yet; the ZIP is the current `main` branch. / Aún no hay una versión empaquetada; el ZIP es la rama `main` actual.)

```bash
git clone https://github.com/lordciber12/linux-process-sentinel.git
cd linux-process-sentinel && python3 -m process_sentinel serve
```

Then open <http://127.0.0.1:8787> in your browser. Optional: `pip install .` installs a `process-sentinel` command (not verified yet, see *Verification status*).

Other commands:

```bash
python3 -m process_sentinel scan                    # table in the terminal
python3 -m process_sentinel scan --lang es --min-level medium
python3 -m process_sentinel scan --json
python3 -m process_sentinel show PID
python3 -m process_sentinel serve --port 8787       # --proc-root DIR for a fake /proc (tests)
```

## Screenshots

| Overview | Process detail (Spanish) |
|---|---|
| ![UI screenshot](docs/images/screenshot-ui.png) | ![Detail drawer screenshot in Spanish](docs/images/screenshot-detail-es.png) |

These two PNGs are **real screenshots** of the served UI (headless Chromium) taken against the *synthetic fixture tree* used by the tests, not against a real machine. Regenerate them with `python3 scripts/make_screenshot.py --chrome /path/to/chrome`. The SVG files [`docs/images/mockup-ui.svg`](docs/images/mockup-ui.svg) and [`docs/images/mockup-drawer.svg`](docs/images/mockup-drawer.svg) are illustrative **mockups** (labelled as such), not screenshots.

## Features

- Dark, offline, single-page UI: summary cards, search, filters (level, user, has network, not package-owned), sortable table, confidence bar, listening ports, executable category.
- Side drawer per process: Identity, Package & integrity, Permissions (capabilities, uid, `no_new_privs`), Paths, Network, Persistence, *Why this level* (each reason with weight, evidence and how it was verified) and *What to do*.
- *What to do* only **suggests** read-only commands (for example `ls -l /proc/PID/exe`, `dpkg -S path`) that you may run yourself. The tool never executes them.
- English / Spanish toggle (remembered in your browser), optional auto-refresh (off by default), manual rescan, client-side export of the current view to JSON or CSV, keyboard friendly.
- All process names, command lines and paths are untrusted input and are rendered as plain text only.
- Command line `scan` / `show` with `--json`, and the same logic behind the web UI.

## How risk is decided

Each rule adds or removes points. **HIGH ≥ 50, MEDIUM ≥ 20, otherwise LOW** (score between 0 and 100). Full details and what each rule verifies: [docs/RULES.md](docs/RULES.md).

| Rule | Points | Fires when |
|---|---|---|
| `exe_deleted` | +50 (+10 if package-owned in a system dir) | executable deleted or memfd |
| `exe_in_tmp` | +50 | executable under `/tmp`, `/dev/shm`, `/var/tmp` |
| `package_hash_mismatch` | +50 | package-owned file whose MD5 differs from the dpkg manifest |
| `root_exe_user_writable` | +50 | root process whose executable is in tmp / `/home` / `/root` |
| `exe_hidden_home_dir` | +20 | executable in a hidden directory below a home |
| `listens_all_non_package` | +20 | listens on all interfaces, binary not package-owned |
| `public_conn_from_tmp_home` | +20 | public IP connection from a tmp/home binary |
| `dangerous_caps_non_package` | +20 | non-root, non-package process with dangerous capabilities |
| `persistence_user_writable` | +20 | tmp/home binary referenced by systemd, cron, autostart, shell startup |
| `ld_preload_present` | +20 | `LD_PRELOAD` exists (presence only, value never read) |
| `maps_from_tmp` | +20 | memory maps files from a tmp directory |
| `fake_kernel_thread_name` | +20 | looks like `[kthread]` but has an executable |
| `not_package_owned_outside_system` | +15 | no owning package, outside system dirs (stays LOW, shows *Unknown*) |
| `package_hash_verified` | −30 | package-owned and hash matches the manifest |

**Confidence** is the share of inspected fields that could be read. Unreadable data lowers confidence and never raises the score.

**Honest limits:** these are heuristics. Legitimate software can trigger them (developer builds in `/tmp`, an app in `/opt`, a process whose package was just upgraded) and a careful attacker can avoid them. A LOW level does not mean safe and a HIGH level does not mean malicious.

## What it will never do

- Kill, signal, suspend or renice a process.
- Block accounts, change files, permissions, firewall rules, services or packages.
- Execute the commands it suggests, or any command typed by the page.
- Send anything over the network, or phone home.
- Declare a process safe or malicious.

The only subprocess it may start is a read-only package query (`rpm -qf`) when an RPM database is present and no other database was consulted.

## Privacy

- The server binds to `127.0.0.1` only, answers `GET` only (anything else gets 405), and rejects requests whose `Host` header is not `localhost` / `127.0.0.1` (DNS-rebinding protection).
- Strict `Content-Security-Policy` (`default-src 'self'`; inline script/style allowed only by hash), `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.
- Environment variable **values** are never kept, shown or exported: `/proc/PID/environ` is read only to check whether the name `LD_PRELOAD` exists, and the content is discarded. Command lines can contain secrets typed by users; they are shown in your local page and in exports you create, so treat exported files accordingly.
- No analytics, no CDN, no external fonts. The only external text is a link to this repository's page.

## Permissions

- **Normal user:** you can see your own processes fully, but many fields of other users' processes are unreadable (`/proc/PID/exe`, `fd`, `environ`). The tool then reports **lower confidence** and may show *Unknown*.
- **Root (for example `sudo python3 -m process_sentinel serve`):** fuller view and higher confidence. It is still strictly read-only. Running as root is optional; the page is still bound to localhost.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

Optional CI template (not active, because workflows are managed separately): [ci/github-workflows/tests.yml.example](ci/github-workflows/tests.yml.example).

## Limitations

- Linux has **no universal binary-signature scheme**. Integrity is checked only against what package managers record: dpkg `md5sums` (MD5 is weak and only detects accidental or naive changes). pacman and rpm ownership is best-effort and has no hash comparison.
- Heuristics can produce false positives and false negatives.
- Containers and other PID/mount namespaces: paths and package databases seen from the host may not describe what runs inside a container.
- A stripped-down or hardened `/proc` (`hidepid`) reduces what can be read.
- Findings describe the machine at scan time only.

## Verification status

Only what was run in the development sandbox is claimed. In that sandbox (Python 3.13, Node present, Chromium present) the unit test suite, an import check with `-W error`, a crash-check scan of the sandbox's own `/proc`, a JS syntax check with Node and a headless-Chromium rendering of the UI against the synthetic fixture tree were run. The output of the sandbox's own processes is **not** a claim about any real machine.

**Not verified:** real Linux hosts and distributions, rpm and pacman systems, Python 3.8 specifically, installation via `pip install .` / the console script, the optional CI template, and rendering in browsers other than headless Chromium. Please report what you find.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md). History: [CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE).

---

<a id="español"></a>

**[English](#linux-process-sentinel)** · Español

# Linux Process Sentinel (Español)

Visor gratuito, de código abierto (MIT) y de **solo lectura** que lee `/proc` en tu máquina Linux y da a cada proceso una **pista** de riesgo (BAJO / MEDIO / ALTO), un nivel de confianza y las razones verificables. Cuando no hay evidencia suficiente muestra una etiqueta neutra aparte, **Desconocido**, que *no* es una señal de peligro. Levanta una pequeña página web solo en `127.0.0.1`. Solo biblioteca estándar de Python: sin llamadas de red, sin telemetría, sin CDN, sin fuentes externas.

> **Solo lectura. Nunca mata procesos ni cambia tu sistema. Un nivel de riesgo es una pista, no un veredicto.**
> Esta herramienta nunca demuestra que un proceso sea seguro o malicioso. Solo lista indicadores que puedes comprobar tú mismo.

## Descargar

[![Descargar ZIP](https://img.shields.io/badge/%E2%AC%87%20Download%20ZIP%20%2F%20Descargar%20ZIP-main-22d3ee?style=for-the-badge)](https://github.com/lordciber12/linux-process-sentinel/archive/refs/heads/main.zip)

Enlace directo: <https://github.com/lordciber12/linux-process-sentinel/archive/refs/heads/main.zip> (aún no hay una versión empaquetada; es la rama `main` actual).

```bash
git clone https://github.com/lordciber12/linux-process-sentinel.git
cd linux-process-sentinel && python3 -m process_sentinel serve
```

Después abre <http://127.0.0.1:8787> en el navegador. Opcional: `pip install .` instala el comando `process-sentinel` (sin verificar todavía, ver *Estado de verificación*).

## Capturas

Las dos capturas de arriba son **reales** (Chromium sin interfaz) del UI servido sobre el *árbol de prueba sintético* de los tests, no sobre una máquina real. Los SVG `mockup-*.svg` son **maquetas ilustrativas**, no capturas.

## Características

- Interfaz oscura, sin conexión, de una sola página: tarjetas de resumen, búsqueda, filtros (nivel, usuario, con red, sin paquete propietario), tabla ordenable, barra de confianza, puertos en escucha y categoría del ejecutable.
- Panel lateral por proceso: Identidad, Paquete e integridad, Permisos, Rutas, Red, Persistencia, *Por qué este nivel* (cada razón con peso, evidencia y cómo se verificó) y *Qué hacer*.
- *Qué hacer* solo **sugiere** comandos de solo lectura (p. ej. `ls -l /proc/PID/exe`, `dpkg -S ruta`) que tú puedes ejecutar. La herramienta nunca los ejecuta.
- Interruptor ES/EN (se recuerda en el navegador), autoactualización opcional (apagada por defecto), reescaneo manual y exportación de la vista actual a JSON o CSV en el cliente.
- Nombres de proceso, líneas de comandos y rutas son datos no confiables y se muestran siempre como texto plano.

## Cómo se decide el riesgo

Cada regla suma o resta puntos: **ALTO ≥ 50, MEDIO ≥ 20, si no BAJO**. La tabla de reglas de arriba aplica igual; el detalle bilingüe está en [docs/RULES.md](docs/RULES.md). La **confianza** es la proporción de campos que se pudieron leer; los datos ilegibles bajan la confianza y nunca suben la puntuación.

**Límites honestos:** son heurísticas. Software legítimo puede activarlas (compilaciones en `/tmp`, una app en `/opt`, un paquete recién actualizado) y un atacante cuidadoso puede evitarlas. BAJO no significa seguro y ALTO no significa malicioso.

## Lo que nunca hará

- Matar, señalar, suspender ni cambiar la prioridad de un proceso.
- Bloquear cuentas ni modificar archivos, permisos, cortafuegos, servicios o paquetes.
- Ejecutar los comandos que sugiere ni ningún comando escrito en la página.
- Enviar nada por la red ni reportar a ningún servidor.
- Declarar que un proceso es seguro o malicioso.

El único subproceso que puede lanzar es una consulta de paquetes de solo lectura (`rpm -qf`) cuando existe una base RPM y no se consultó otra.

## Privacidad

- El servidor escucha solo en `127.0.0.1`, responde solo a `GET` (lo demás recibe 405) y rechaza peticiones cuyo `Host` no sea `localhost` / `127.0.0.1` (protección contra DNS rebinding).
- `Content-Security-Policy` estricta, `X-Content-Type-Options: nosniff` y `Cache-Control: no-store`.
- Los **valores** de las variables de entorno nunca se guardan, muestran ni exportan: `/proc/PID/environ` solo se lee para saber si existe el nombre `LD_PRELOAD` y el contenido se descarta. Las líneas de comandos pueden contener secretos; se muestran en tu página local y en las exportaciones que generes, trátalas con cuidado.
- Sin analítica, sin CDN, sin fuentes externas.

## Permisos

- **Usuario normal:** ves tus procesos por completo, pero muchos campos de procesos de otros usuarios no son legibles. La herramienta indica **menor confianza** y puede mostrar *Desconocido*.
- **Root** (por ejemplo `sudo python3 -m process_sentinel serve`): vista más completa y mayor confianza. Sigue siendo de solo lectura, y la página sigue ligada a localhost.

## Pruebas

```bash
python3 -m unittest discover -s tests -v
```

## Limitaciones

- En Linux **no existe un esquema universal de firma de binarios**. La integridad solo se compara con lo que registran los gestores de paquetes: `md5sums` de dpkg (MD5 es débil). pacman y rpm: propiedad de paquete en modo mejor esfuerzo, sin comparación de hash.
- Las heurísticas pueden dar falsos positivos y falsos negativos.
- Contenedores y otros espacios de nombres: las rutas y bases de paquetes del anfitrión pueden no describir lo que corre dentro de un contenedor.
- Un `/proc` restringido (`hidepid`) reduce lo que se puede leer.
- Los resultados describen la máquina solo en el momento del escaneo.

## Estado de verificación

Solo se afirma lo que se ejecutó en el entorno de desarrollo (sandbox; Python 3.13, con Node y Chromium): la suite de pruebas, la importación con `-W error`, un escaneo de comprobación de fallos sobre el `/proc` del propio sandbox, la comprobación de sintaxis de JS con Node y el renderizado del UI en Chromium sin interfaz sobre el árbol de prueba sintético. La salida de los procesos del sandbox **no** es una afirmación sobre ninguna máquina real.

**No verificado:** máquinas Linux reales y distribuciones, sistemas rpm y pacman, Python 3.8 en concreto, la instalación con `pip install .` y el comando de consola, la plantilla de CI opcional y otros navegadores. Si lo pruebas, cuéntanos qué encuentras.

## Contribuir

Ver [CONTRIBUTING.md](CONTRIBUTING.md). Reportes de seguridad: [SECURITY.md](SECURITY.md). Historial: [CHANGELOG.md](CHANGELOG.md).

## Licencia

MIT, ver [LICENSE](LICENSE).
