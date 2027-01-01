### Extension URL

https://github.com/J0ey17/401-403-bypasser

### Version number

2.7.0

### Contact details

testing4bugs00@gmail.com

### Extension overview

A Java 21 + Montoya API 2026.7 Burp Suite extension that automates baseline-first testing for 401 Unauthorized and 403 Forbidden authorization bypasses. It queues requests from Burp, generates catalog-driven path, header, verb, auth and framework/CVE bypass variants from a unified deduped repertoire, sends them through Burp with rate limiting and target-scope checks, and stores each execution as a persisted dashboard Run containing all results and full request/response evidence.

### Key features

- Baseline-first comparison that surfaces possible bypasses, interesting results, exposures and low-confidence 400/405 review cases with classification reason/evidence.
- Unified catalog-driven repertoire (94 techniques, 42 segment transforms, 331 rules, 14 categories) executed by a generic rule engine with lazy streaming and per-template variant dedupe.
- Three scan levels ranked by likelihood/cost/risk: Fast Scan, Balanced Scan (default) and In-Depth Scan (includes sensitive-path probes).
- Runs dashboard persisted in the Burp project: every run keeps metadata, config snapshot, summary counts, every result row and full request/response bytes for all rows. Rename/delete/clear runs from the dashboard.
- Ruleset / Catalogue window generated from the catalog (search, category filter, scan levels, techniques, rules, sources and CVEs).
- Burp-native Request/Response viewer tabs with side-by-side baseline comparison; all rows shown by default.
- Settings panel integrated into Burp's native Settings dialog via `registerSettingsPanel`.
- Lightweight context menu: request-to-template conversion runs only when the menu action is clicked.
- Safe defaults: scope enforcement, confirmation dialog, safe-method verb filtering, probes only in In-Depth. Queue tab has optional new-push deduplication by Method + URL (off by default).

### Build

Java 21 + Montoya API 2026.7 + Gradle; build with `./gradlew jar` (output `build/libs/401-403-bypasser-2.7.0.jar`).

### Credits

See [CREDITS.md](CREDITS.md) for complete credits, attribution and source references.

### Usage instructions

1. Right-click selected requests in Burp and choose "Send to Authorization-Check Engine".
2. Open the "401/403 v2.7.0" tab, review the Queue, open Ruleset / Catalogue from the toolbar, choose settings in Burp's native Settings dialog (401/403 Bypass Extension panel), choose a scan level and click Run.
3. Review the run in the Runs dashboard; select any row to inspect classification evidence and full retained request/response; save the Burp project to persist runs.
