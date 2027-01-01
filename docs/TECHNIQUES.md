# Bypass technique repertoire — v2.7.0

The extension now uses a single bundled JSON repertoire
(`src/main/resources/io/github/j0ey17/bypass/rules/catalog.json`) as the source
of truth for all rules. It merges the classic tool rules with the deduped
source-derived 401/403 bypass techniques into 94 techniques, 42 segment
transforms, 331 rules and 14 categories.

## Scan levels

| Level | Coverage |
|---|---|
| Fast Scan | High-likelihood, low-cost checks for quick triage |
| Balanced Scan | Default: full classic ruleset plus common source-derived additions |
| In-Depth Scan | All rules including aggressive/large payloads and sensitive-path probes |

## Categories

Path Segment Tricks · Whole-Path Tricks · Framework & CVE Path Tricks ·
Sensitive-Path Probes · URL / Routing Headers · IP Trust Headers ·
Host Header Variants · Scheme & Port Headers · Other Headers ·
Methods & Method Override · Auth & Tokens · Query & Parameter Tricks ·
Protocol / Wire Tricks · Discovery / Manual.

## Execution and dedupe

- Segment transforms are evaluated lazily per segment (Single/Pairwise/Full
  combination modes; Full requires a non-zero Max requests cap).
- Whole-path, header, auth, verb, probe and query rules are declarative
  operation descriptors executed by the generic catalog engine.
- Analytic counts are calculated from catalog metadata before requests are
  generated; no payload list is materialized for the whole plan.
- Per-template variant dedupe suppresses byte-identical generated requests
  (method + URL + ordered headers + body) before the rate limiter.
- Baseline responses not in 401/403 are skipped; In-Depth sensitive-path probes
  use origin root/nonexistent baselines to suppress soft-404 responses.

## Result classification

**Normal variants:**

- only evaluated when the baseline returns **401 or 403** and a response exists
- `2xx` → **POSSIBLE_BYPASS** unless body hash equals baseline
- `3xx` (not 304) → **POSSIBLE_BYPASS**, except missing/login-hint `Location` → **INTERESTING**
- `400` / `405` → **INTERESTING** low-confidence review
- `5xx` → **INTERESTING**
- `404` / other 4xx / 401 / 403 → not flagged

**Sensitive-path probes:** suppressed when matching origin root/notfound
status+body hash; `2xx` → **EXPOSURE** (deduped by body hash per origin);
`3xx`/`5xx` → **INTERESTING**.

## Request construction notes

- Baseline uses the original `HttpRequest` via Montoya `api.http().sendRequest`.
- Variants preserve Host unless a rule changes/removes it, preserve HTTP
  version/body bytes, strip Content-Length/Transfer-Encoding and recalculate.
- Full request/response bytes are retained for every row and persisted in the
  Burp project via Montoya extensionData.
