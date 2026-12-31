# Contributing / Contribuir

Thanks for helping. / Gracias por ayudar.

## Ground rules / Reglas básicas

- **Read-only is the core promise.** No change may kill, signal or modify processes, accounts, files or system settings, and the web UI may only *suggest* commands, never run them. / **Solo lectura es la promesa central.**
- Python standard library only (target Python 3.8+). No third-party runtime dependencies, no CDN, no external fonts, no network calls, no telemetry.
- Treat everything read from `/proc` as untrusted. In the web UI use text nodes / `textContent` only (a test forbids `innerHTML`).
- Every user-visible string exists in English and Spanish (`process_sentinel/i18n.py` and the `I18N` table in `process_sentinel/web/index.html`; tests check key parity).
- Wording: describe indicators, never say a process is "safe", "trusted", "malicious" or similar.
- New scoring rules need: a weight, bilingual text, a "verified with" explanation, an entry in `docs/RULES.md` and a test using the synthetic fixtures in `tests/fixtures.py`.

## Setup and tests / Pruebas

```bash
git clone https://github.com/lordciber12/linux-process-sentinel.git
cd linux-process-sentinel
python3 -m unittest discover -s tests -v
python3 -m process_sentinel serve --proc-root /some/fake/proc   # optional
```

Tests build fake `/proc`, dpkg and persistence trees in a temp directory; they never need root. If `node` is installed, the JS syntax is also checked.

## Pull requests

Keep changes small and focused, explain what you verified and what you could not. Please do not add funding, donation or advertising content.
