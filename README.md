# Linux Process Sentinel

Free, open-source (MIT) Linux process risk viewer. It reads `/proc` and classifies each process as LOW / MEDIUM / HIGH with verifiable reasons, a confidence level and a separate "Unknown" badge when evidence is insufficient. It is strictly **read-only**: it never kills processes, blocks accounts or changes the system. HIGH means "strong suspicious indicators, review manually", not a verdict. Python standard library only; no network, no telemetry.

Visor de riesgo de procesos para Linux (solo lectura): clasifica cada proceso como BAJO / MEDIO / ALTO con razones verificables, nivel de confianza y una etiqueta "Desconocido" aparte cuando la evidencia es insuficiente. Nunca mata procesos ni modifica el sistema.

## Run / Ejecutar

```
python3 -m process_sentinel scan                 # table / tabla
python3 -m process_sentinel scan --lang es --min-level medium
python3 -m process_sentinel scan --json
python3 -m process_sentinel show PID
```

Tests: `python3 -m unittest discover -s tests -v`. Rule list: [docs/RULES.md](docs/RULES.md).

**Work in progress / en desarrollo:** web UI, logo and full docs come in part 2 / la interfaz web, el logo y la documentación completa llegan en la parte 2.
