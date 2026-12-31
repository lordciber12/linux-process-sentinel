# Changelog

Format based on Keep a Changelog. No packaged release exists yet.

## [Unreleased]

### Added
- `serve` command: local web server on 127.0.0.1 only (GET only, Host-header check, CSP with hashes, no-store, nosniff), `--port`, `--proc-root`.
- Offline single-page dark UI (EN/ES): summary cards, search, filters, sortable table, Unknown badge, detail drawer with reasons and suggested read-only commands, auto-refresh (off by default), rescan, JSON/CSV export of the current view.
- Assets: logo, banner, social preview, illustrative mockups, real screenshots of the UI over the synthetic fixture tree, `scripts/make_screenshot.py`.
- Bilingual README, CONTRIBUTING, SECURITY, CI template in `ci/github-workflows/tests.yml.example`.
- Tests for the HTTP server and the page.

## [0.1.0] - part 1

- Collector, provenance (dpkg/pacman/rpm best-effort), persistence index, scoring rules, EN/ES strings, `scan` and `show` CLI, tests, `docs/RULES.md`.
