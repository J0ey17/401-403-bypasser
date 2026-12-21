# 401/403 Bypass Extension

A Burp Suite extension (Python/Jython) for automated, baseline-first testing of
**401 Unauthorized** and **403 Forbidden** authorization bypasses. Select
requests in Burp, send them to the extension, and it builds focused bypass variants
around path normalization, headers, HTTP verbs, authentication tokens, API
versions and framework-specific paths.

> Use only against systems you are authorized to test. The extension sends real
> HTTP requests through Burp using the queued requests as templates.

## Features

- **Baseline-first:** each queued request is sent unmodified first; variant
  responses are compared against that baseline so only meaningful differences
  are flagged as possible bypasses.
- **Toggleable payload groups:**
  - Special path (3)
  - Path normalization (42)
  - Segment case / encoding (up to 2 variants per path segment)
  - API version downgrade (`v0`–`v4`, `beta`, `internal`, `latest`)
  - Framework path (11)
  - Agartha 403 corpus (inspired by and adapted from [Agartha](https://github.com/volkandindar/agartha) by Volkan Dindar)
  - Header checks (79 variants: rewrite/IP/content-type/override rules, localhost-URL header values and `Host` removal)
  - Auth / token checks (401) (27 variants)
  - HTTP verb checks (12 verbs)
  - Framework probes (116 per origin, e.g. actuator, Docker, etcd paths)
- **Queue multiple requests** from Proxy history, Repeater, Intruder or other
  message editors via the context-menu item **Send to Authorization-Check
  Engine**. Duplicate method/URL/body entries are ignored.
- **Rate limiting:** configurable requests per second, delay in ms, and maximum
  request count.
- **Findings table:** `#`, `Variant Request`, `Baseline Response`,
  `Variant Response`, `Finding` columns with search, status filter,
  "Findings only" mode, and baseline/variant request/response viewers.
- **Controls:** Estimate, Run, Stop, Clear Queue, Clear Results, Export HAR.
- Runs on a background thread and stops cleanly when the extension is unloaded.

## Bypass technique catalog

Every technique currently implemented is documented with its rule ID, behavior
and example in [`docs/TECHNIQUES.md`](docs/TECHNIQUES.md): all 42 path
normalization rules, 11 framework path tricks, the Agartha 403 corpus marker
and suffix lists, all 79 header variants, 27 auth/token mutations, 12 HTTP
verbs and all 116 framework/sensitive-path probes, plus the response
classification rules.

This catalog describes what is currently configured — not every bypass that
exists. Bypass techniques are open-ended, and new ones are added as they are
found; contributions are welcome.

## Requirements

- Burp Suite Professional or Community with Python (Jython) extension support.
- No third-party Python packages are required.

## Installation

### From the GitHub release

1. Download `401_403-Bypasser.py` from the
   [latest release](https://github.com/J0ey17/401-403-bypasser/releases/latest).
2. In Burp Suite, open **Extensions → Installed → Add**.
3. Set **Extension type** to **Python** and select `401_403-Bypasser.py`.
4. A new **401/403 v1.8** tab appears.

### From source

Clone the repository and load `401_403-Bypasser.py` as a Python extension in
Burp Suite. There is no build step.

## Usage

1. Right-click one or more requests in Burp (for example Proxy history or
   Repeater) and choose **Send to Authorization-Check Engine**.
2. Open the **401/403 v1.8** tab. Review the queued requests under **Queue**.
3. Configure **Rate Limiting** (requests per second, delay, max requests) and
   enable or disable the payload groups you want to test.
4. Optionally click **Estimate** to see how many requests the run will send.
5. Click **Run**. Use **Stop** to stop after the current request.
6. Review the **Findings** tab. Use the search box, status dropdown and
   **Findings only** checkbox to filter results. Select a row to view the
   baseline and variant requests/responses below the table.
7. Click **Export HAR** to save the results for reporting.

## How it works

- The extension stores each selected request as a template and sends it once as
  a baseline.
- For each enabled payload group it builds mutated requests (different path
  forms, headers, methods, auth variations or framework paths) and sends them
  through Burp with the configured rate limit.
- Each variant response is classified against the baseline. Responses that keep
  the baseline denial (for example 401/403 with no meaningful change) are hidden
  by default, while potential bypasses are shown in the findings table.
- All HTTP traffic is sent through Burp's own HTTP stack, so upstream
  proxies, scope and project settings are respected.

## Project layout

```
401_403-Bypasser.py   Single-file Burp Python/Jython extension
docs/TECHNIQUES.md    Complete catalog of every implemented bypass technique
BappManifest.bmf      BApp Store manifest
BappDescription.html  BApp Store description fragment
BAPP_SUBMISSION.md    Draft submission body for the BApp Store portal
README.md             This file
CHANGELOG.md          Version history
```

## Author and credits

- **Author:** Shantanu Saxena ([@j0ey17](https://github.com/j0ey17))
- **Coded by:** DeepSeek
- **Agartha credit:** The Agartha 403 corpus and related bypass techniques are
  inspired by and adapted from [Agartha](https://github.com/volkandindar/agartha)
  by **Volkan Dindar** ([@volkandindar](https://github.com/volkandindar)).

> Standing on the shoulders of giants — this extension exists thanks to work
> like Agartha.

## License

MIT License. See [LICENSE](LICENSE).

## Disclaimer

This extension is intended for authorized security testing only. You are
responsible for ensuring you have permission to test every target and for
complying with applicable scope agreements and laws.
