### Extension URL

https://github.com/J0ey17/401-403-bypasser

### Version number

1.8

### Select additional compatible products and features

- [ ] Community
- [ ] DAST
- [ ] Burp AI

### Author display name

Shantanu Saxena

### Contact details (optional)

_No response_

### Discord username (optional)

_No response_

### I confirm that the following is true:

- [ ] I have permission from all relevant persons to submit this extension to the BApp Store for public use, under the [terms and conditions of the EULA](https://portswigger.net/legal).
- [ ] I have read and understood the [submission requirements for the BApp Store](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating/bapp-store-acceptance-criteria).

### Extension overview

A Burp Suite extension that automates baseline-first testing for 401 Unauthorized and 403 Forbidden authorization bypasses. It queues requests from Burp, generates toggleable path, header, verb, auth, version and framework-specific bypass variants, sends them through Burp with rate limiting, and highlights responses that differ from the baseline.

### Key features

- Baseline-first comparison that surfaces only possible bypasses.
- Toggleable payload groups including special paths, 42 path normalization rules, API versions, 11 framework path tricks, Agartha 403 corpus, 79 header variants, 27 auth/token mutations, 12 HTTP verbs and 116 framework probes per origin. Every technique is documented in docs/TECHNIQUES.md.
- Multiple queued requests, rate limiting, findings filters, request/response viewers and HAR export.

### Credits

- Author: Shantanu Saxena (@J0ey17)
- Coded by: DeepSeek
- Agartha credit: The Agartha 403 corpus and related bypass techniques are inspired by and adapted from Agartha by Volkan Dindar (https://github.com/volkandindar/agartha).

### Usage instructions

1. Right-click selected requests in Burp and choose "Send to Authorization-Check Engine".
2. Open the "401/403 v1.8" tab, configure rate limits and payload groups, and click Run.
3. Review the Findings tab and select rows to inspect requests/responses or export a HAR file.
