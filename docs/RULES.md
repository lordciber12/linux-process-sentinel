# Scoring rules / Reglas de puntuación

All rules are evaluated read-only on data from `/proc`, the package databases and persistence files.
Todas las reglas se evalúan en solo lectura sobre `/proc`, las bases de paquetes y archivos de persistencia.

Levels / Niveles: **HIGH/ALTO** score ≥ 50 ("strong suspicious indicators, review manually" / "indicadores sospechosos fuertes, revisar manualmente"), **MEDIUM/MEDIO** ≥ 20, otherwise **LOW/BAJO**. The score is floored at 0 and capped at 100. A HIGH level is a prompt to review, not a verdict.

**Confidence / Confianza** (high/medium/low = alta/media/baja): share of the 9 inspected fields that could be read (stat, status, cmdline, exe, cwd, fd, maps, environ, package database). ≥ 85 % high, ≥ 55 % medium, else low. A field that cannot be read is recorded as "unreadable"; it lowers confidence and never raises the score.

**Unknown / Desconocido**: a separate badge, not a danger level. Set when the level is LOW and either the binary is not package-owned outside system directories (e.g. under `/opt` or a home) or confidence is low. Kernel threads are LOW with high confidence and never Unknown.

| Rule id | Weight | Fires when / Se activa cuando | Verified by / Verificado con |
|---|---|---|---|
| `exe_deleted` | +50 (+10 if the path is package-owned in a system dir, typical after an upgrade) | exe link ends in "(deleted)" or points to a memfd | `/proc/PID/exe` |
| `exe_in_tmp` | +50 | exe under `/tmp`, `/dev/shm`, `/var/tmp` | `/proc/PID/exe` |
| `exe_hidden_home_dir` | +20 | dot-directory below `/home/*` or `/root` in the exe path | `/proc/PID/exe` |
| `not_package_owned_outside_system` | +15 | package databases were consulted, no owner, exe outside `/usr /bin /sbin /lib*`. Alone it stays LOW with the Unknown badge | dpkg `.list`, pacman `files`, `rpm -qf` |
| `package_hash_mismatch` | +50 | owner found (dpkg) and the file MD5 differs from the package `md5sums` | dpkg `md5sums` |
| `package_hash_verified` | −30 | owner found and MD5 equals the manifest | dpkg `md5sums` |
| `listens_all_non_package` | +20 | listening on `0.0.0.0`/`::` and exe not owned by a package | `/proc/PID/fd` inodes + `/proc/net/{tcp,tcp6,udp,udp6}` |
| `public_conn_from_tmp_home` | +20 | established connection to a public IP from a tmp/home exe | same as above, `ipaddress` classification |
| `dangerous_caps_non_package` | +20 | non-root, not package-owned, effective caps include `CAP_SYS_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE` or `CAP_SETUID` | `CapEff` in `/proc/PID/status` |
| `root_exe_user_writable` | +50 | UID 0 and exe under tmp-like dirs, `/home` or `/root` | `/proc/PID/status`, exe |
| `persistence_user_writable` | +20 | exe in a tmp/home path is referenced by systemd units (`Exec*` lines), cron, `rc.local`, XDG autostart, `~/.bashrc`, `~/.profile`, or runs in a systemd unit whose file was found. Evidence: "referenced in PATH line N" (line content is never shown) | persistence files, `/proc/PID/cgroup` |
| `ld_preload_present` | +20 | `LD_PRELOAD` exists in the environment; only presence is checked, the value is never put in the output | `/proc/PID/environ` (skipped if unreadable) |
| `maps_from_tmp` | +20 | memory maps include files under tmp-like dirs (other than the exe) | `/proc/PID/maps` |
| `fake_kernel_thread_name` | +20 | name or argv[0] looks like `[kthread]` but the process has an exe | `/proc/PID/cmdline`, exe |

Limits / Límites: MD5 manifests only cover dpkg; pacman and rpm give ownership only. Package ownership is not a guarantee of safety, and a missing owner is not proof of a problem. / Los manifiestos MD5 solo cubren dpkg; pacman y rpm solo indican propiedad. Pertenecer a un paquete no garantiza seguridad, y no tener paquete no prueba un problema.
