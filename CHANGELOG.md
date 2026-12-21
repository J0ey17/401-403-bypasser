# Changelog

All notable changes to this project are documented in this file.

## [1.8] - 2026-12-08

### Added

- Initial public release of the 401/403 Bypass Extension.
- Baseline-first authorization bypass testing for 401/403 responses.
- Toggleable payload groups: special path, normalization, segment case/encode, version, framework path, Agartha 403 corpus, header checks, auth/token checks, verb checks, framework probes.
- Queue management, estimate, rate limiting, findings filters, request/response viewers and HAR export.
- Complete bypass technique catalog with rule IDs and examples in `docs/TECHNIQUES.md`.
- Agartha 403 corpus and related techniques credited to Volkan Dindar's [Agartha](https://github.com/volkandindar/agartha).
