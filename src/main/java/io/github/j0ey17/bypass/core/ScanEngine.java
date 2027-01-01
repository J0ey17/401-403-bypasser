package io.github.j0ey17.bypass.core;

import burp.api.montoya.MontoyaApi;
import io.github.j0ey17.bypass.http.BurpRequestSender;
import io.github.j0ey17.bypass.http.RawRequestBuilder;
import io.github.j0ey17.bypass.model.Attempt;
import io.github.j0ey17.bypass.model.ClassificationResult;
import io.github.j0ey17.bypass.model.FrameworkSignature;
import io.github.j0ey17.bypass.model.HttpBytes;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.model.RetainedMessage;
import io.github.j0ey17.bypass.model.ScanResponse;
import io.github.j0ey17.bypass.model.TargetInfo;
import io.github.j0ey17.bypass.payload.AttemptPlan;
import io.github.j0ey17.bypass.payload.FrameworkProbes;
import io.github.j0ey17.bypass.payload.UrlUtils;
import io.github.j0ey17.bypass.run.ScanRun;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/** Background scan orchestration with cancellation, scope enforcement and per-run retention. */
public final class ScanEngine {

    private final MontoyaApi api;
    private final Object lock = new Object();
    private final Map<String, Map<String, Integer>> frameworkBaselineRows = new LinkedHashMap<>();
    private final Map<String, Map<String, FrameworkSignature>> frameworkBaselines = new LinkedHashMap<>();
    private final Map<String, Set<String>> exposureSeen = new LinkedHashMap<>();
    private final AtomicBoolean stopRequested = new AtomicBoolean(false);

    private volatile boolean running;
    private volatile Thread worker;
    private volatile int sentRequests;
    private volatile int totalRequests;
    private volatile int skippedTemplates;
    private volatile int skippedScope;
    private volatile int maxRequests;

    public ScanEngine(MontoyaApi api) {
        this.api = api;
    }

    public boolean isRunning() {
        return running;
    }

    public int totalRequests() {
        return totalRequests;
    }

    public static int countPlan(List<RequestTemplate> templates, ScanConfig config) {
        long total = AttemptPlan.countPlan(templates, config);
        return total > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) total;
    }

    public boolean start(List<RequestTemplate> templates, ScanConfig config,
                         ScanRun run, ScanListener listener) {
        synchronized (lock) {
            if (running) {
                return false;
            }
            frameworkBaselines.clear();
            frameworkBaselineRows.clear();
            exposureSeen.clear();
            sentRequests = 0;
            skippedTemplates = 0;
            skippedScope = 0;
            maxRequests = config.maxRequests();
            totalRequests = countPlan(templates, config);
            run.setPlannedRequests(totalRequests);
            stopRequested.set(false);
            running = true;
            Thread thread = new Thread(() -> runScan(new ArrayList<>(templates), config, run, listener),
                    "401403-scan");
            thread.setDaemon(true);
            worker = thread;
            thread.start();
            return true;
        }
    }

    public void stop() {
        stopRequested.set(true);
        Thread current = worker;
        if (current != null) {
            current.interrupt();
        }
    }

    public void shutdown() {
        stopRequested.set(true);
        Thread current = worker;
        if (current != null) {
            current.interrupt();
            if (current != Thread.currentThread()) {
                try {
                    current.join(300);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
        running = false;
        worker = null;
    }

    private boolean shouldStop() {
        if (stopRequested.get() || Thread.currentThread().isInterrupted()) {
            return true;
        }
        if (maxRequests > 0 && sentRequests >= maxRequests) {
            stopRequested.set(true);
            return true;
        }
        return false;
    }

    private boolean isInScope(String url) {
        try {
            return api.scope().isInScope(url);
        } catch (Exception e) {
            return true;
        }
    }

    private void runScan(List<RequestTemplate> templates, ScanConfig config,
                         ScanRun run, ScanListener listener) {
        long startNanos = System.nanoTime();
        try {
            RateLimiter limiter = new RateLimiter(config.rate(), config.delayMs());
            Set<String> eligibleOrigins = new LinkedHashSet<>();
            for (RequestTemplate template : templates) {
                if (shouldStop()) {
                    break;
                }
                Attempt baselineAttempt = new Attempt("baseline", "baseline", "Original API call",
                        template.url(), template.method(), Map.of(), List.of(), false,
                        "", "", template.rawRequestCopy());
                ScanResponse baseline = sendAttempt(template, baselineAttempt, null, config, limiter, listener, run);
                if (baseline == null || baseline.status() == null) {
                    if (!shouldStop()) {
                        skippedTemplates++;
                        listener.onLog("Skipped " + template.method() + " " + template.url()
                                + ": baseline failed or got no response");
                    }
                    continue;
                }
                if (baseline.status() != 401 && baseline.status() != 403) {
                    skippedTemplates++;
                    listener.onLog("Skipped " + template.method() + " " + template.url()
                            + ": baseline status is " + baseline.status() + " (not 401/403)");
                    continue;
                }
                if (!template.origin().isEmpty()) {
                    eligibleOrigins.add(template.origin());
                }
                java.util.Iterator<Attempt> attempts = AttemptPlan.stream(template, config);
                while (attempts.hasNext()) {
                    if (shouldStop()) {
                        break;
                    }
                    Attempt attempt = attempts.next();
                    sendAttempt(template, attempt, baseline, config, limiter, listener, run);
                }
            }

            if (config.probesEnabled() && !eligibleOrigins.isEmpty() && !shouldStop()) {
                Map<String, RequestTemplate> originTemplates = new LinkedHashMap<>();
                for (RequestTemplate template : templates) {
                    String origin = template.origin();
                    if (eligibleOrigins.contains(origin) && !originTemplates.containsKey(origin)) {
                        originTemplates.put(origin, template);
                    }
                }
                for (String origin : eligibleOrigins) {
                    if (shouldStop()) {
                        break;
                    }
                    RequestTemplate template = originTemplates.get(origin);
                    if (template == null) {
                        continue;
                    }
                    for (FrameworkProbes.BaselinePath baselinePath : FrameworkProbes.BASELINE_PATHS) {
                        if (shouldStop()) {
                            break;
                        }
                        Attempt baselineAttempt = new Attempt(
                                "framework-baseline", "framework-baseline:" + baselinePath.key(),
                                "Framework baseline " + baselinePath.path(),
                                origin + baselinePath.path(), "GET", Map.of(), List.of(),
                                true, origin, baselinePath.key(), null);
                        sendAttempt(template, baselineAttempt, null, config, limiter, listener, run);
                    }
                    for (FrameworkProbes.Probe probe : FrameworkProbes.PROBES) {
                        if (shouldStop()) {
                            break;
                        }
                        Attempt probeAttempt = new Attempt(
                                "framework", "framework:" + probe.category() + ":" + probe.path(),
                                probe.category() + ": " + probe.name(),
                                origin + probe.path(), "GET", Map.of(), List.of(),
                                true, origin, "", null);
                        sendAttempt(template, probeAttempt, null, config, limiter, listener, run);
                    }
                    if (shouldStop()) {
                        break;
                    }
                }
            }
            long durationMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
            run.setRunStats(sentRequests, skippedTemplates, skippedScope, durationMs);
            listener.onFinished(buildSummary(run), stopRequested.get(), false);
        } catch (Throwable t) {
            api.logging().logToError("Scan failed", t);
            listener.onError(t.toString());
            long durationMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
            run.setRunStats(sentRequests, skippedTemplates, skippedScope, durationMs);
            listener.onFinished("Scan failed: " + t.getClass().getSimpleName()
                    + (t.getMessage() == null ? "" : ": " + t.getMessage()), false, true);
        } finally {
            running = false;
            worker = null;
        }
    }

    private ScanResponse sendAttempt(RequestTemplate template, Attempt attempt,
                                     ScanResponse baseline, ScanConfig config,
                                     RateLimiter limiter, ScanListener listener,
                                     ScanRun run) {
        if (shouldStop()) {
            return null;
        }
        if (config.scopeOnly() && !isInScope(attempt.url())) {
            skippedScope++;
            return null;
        }
        if (!limiter.waitIfNeeded(this::shouldStop)) {
            return null;
        }
        sentRequests++;
        String startedDateTime = Instant.now().truncatedTo(ChronoUnit.MILLIS).toString();
        long startNanos = System.nanoTime();
        String method = attempt.method() == null || attempt.method().isEmpty()
                ? template.method() : attempt.method();
        byte[] requestBytes;
        try {
            requestBytes = attempt.rawRequest() != null
                    ? attempt.rawRequest() : RawRequestBuilder.build(template, attempt);
        } catch (Exception e) {
            api.logging().logToError("Failed to build request for " + attempt.url(), e);
            requestBytes = (method + " / HTTP/1.1\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        }

        ScanResponse response;
        try {
            response = BurpRequestSender.send(api, template.service(), requestBytes);
        } catch (Exception e) {
            api.logging().logToError("Request failed for " + attempt.url(), e);
            response = ScanResponse.empty("Error");
        }
        long elapsedMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);

        String group = attempt.group();
        ClassificationResult classification;
        String baselineCell;
        String variantCell;
        if ("baseline".equals(group)) {
            String evidence = "baseline " + (response.status() == null ? "N/A" : response.status())
                    + " (" + response.bodyLen() + " B, hash "
                    + shortHash(response.bodyHash()) + ").";
            classification = ClassificationResult.none("baseline",
                    "Original queued request used as the baseline for comparison.",
                    evidence, "Baseline " + (response.status() == null ? "N/A" : response.status()));
            baselineCell = Classifier.responseCell(response.status(), response.bodyLen(), response.location());
            variantCell = "N/A";
        } else if ("framework-baseline".equals(group)) {
            storeFrameworkBaseline(attempt.origin(), attempt.baselineKey(), response);
            String evidence = "origin baseline '" + attempt.baselineKey() + "': "
                    + (response.status() == null ? "N/A" : response.status())
                    + " (" + response.bodyLen() + " B, hash " + shortHash(response.bodyHash()) + ").";
            classification = ClassificationResult.none("framework-baseline",
                    "Origin baseline used to suppress SPA/soft-404 framework probe responses.",
                    evidence, "Framework baseline " + attempt.baselineKey());
            baselineCell = "N/A";
            variantCell = Classifier.responseCell(response.status(), response.bodyLen(), response.location());
        } else if ("framework".equals(group)) {
            Map<String, FrameworkSignature> baselines = getFrameworkBaselines(attempt.origin());
            classification = Classifier.classifyFrameworkDetailed(response, baselines);
            if (Classifier.EXPOSURE.equals(classification.finding())) {
                String digest = response.bodyHash();
                synchronized (lock) {
                    Set<String> seen = exposureSeen.computeIfAbsent(attempt.origin(),
                            key -> new LinkedHashSet<>());
                    if (!digest.isEmpty() && seen.contains(digest)) {
                        classification = ClassificationResult.none("duplicate-exposure-body",
                                "Framework probe body hash was already reported as EXPOSURE for this origin; duplicate suppressed.",
                                classification.evidence(), "Duplicate body hash · suppressed");
                    } else if (!digest.isEmpty()) {
                        seen.add(digest);
                    }
                }
            }
            baselineCell = "N/A";
            variantCell = Classifier.responseCell(response.status(), response.bodyLen(), response.location());
        } else {
            classification = Classifier.classifyFindingDetailed(baseline, response);
            if (baseline != null) {
                baselineCell = Classifier.responseCell(
                        baseline.status(), baseline.bodyLen(), baseline.location());
            } else {
                baselineCell = "N/A";
            }
            variantCell = Classifier.responseCell(response.status(), response.bodyLen(), response.location());
        }

        int baselineRow = 0;
        if (!"baseline".equals(group) && !"framework-baseline".equals(group)) {
            if ("framework".equals(group)) {
                Integer fwBaselineRow = frameworkBaselineRowFor(attempt.origin());
                baselineRow = fwBaselineRow == null ? 0 : fwBaselineRow;
            } else if (baseline != null && baseline.rowNumber() > 0) {
                baselineRow = baseline.rowNumber();
            }
        }
        String variantRequest = method + " | " + attempt.url();
        int rowNumber = addResult(run, template, attempt, variantRequest, baselineCell, variantCell,
                classification, requestBytes, response, elapsedMs, startedDateTime, listener, baselineRow);
        if ("framework-baseline".equals(group) && attempt.origin() != null
                && attempt.baselineKey() != null) {
            synchronized (lock) {
                frameworkBaselineRows.computeIfAbsent(attempt.origin(), k -> new LinkedHashMap<>())
                        .put(attempt.baselineKey(), rowNumber);
            }
        }
        listener.onProgress(sentRequests, totalRequests);
        return response.withRowNumber(rowNumber);
    }

    private Integer frameworkBaselineRowFor(String origin) {
        if (origin == null) {
            return null;
        }
        synchronized (lock) {
            Map<String, Integer> rows = frameworkBaselineRows.get(origin);
            if (rows == null) {
                return null;
            }
            Integer root = rows.get("root");
            return root != null ? root : rows.get("notfound");
        }
    }

    private static String shortHash(String hash) {
        if (hash == null || hash.isEmpty()) {
            return "-";
        }
        return hash.length() <= 8 ? hash : hash.substring(0, 8);
    }

    private void storeFrameworkBaseline(String origin, String key, ScanResponse response) {
        if (origin == null || origin.isEmpty() || key == null) {
            return;
        }
        synchronized (lock) {
            frameworkBaselines.computeIfAbsent(origin, k -> new LinkedHashMap<>())
                    .put(key, new FrameworkSignature(response.status(), response.bodyHash()));
        }
    }

    private Map<String, FrameworkSignature> getFrameworkBaselines(String origin) {
        synchronized (lock) {
            Map<String, FrameworkSignature> stored = frameworkBaselines.get(origin);
            return stored == null ? Map.of() : new LinkedHashMap<>(stored);
        }
    }

    private int addResult(ScanRun run, RequestTemplate template, Attempt attempt, String variantRequest,
                          String baselineCell, String variantCell, ClassificationResult classification,
                          byte[] requestBytes, ScanResponse response, long elapsedMs,
                          String startedDateTime, ScanListener listener, int baselineRow) {
        String finding = classification.finding();
        RequestSummary requestSummary = summarizeRequest(requestBytes);
        ResponseSummary responseSummary = summarizeResponse(response);
        int status = response.status() == null ? 0 : response.status();
        String statusText = response.status() == null
                ? (response.reason().isEmpty() ? "No Response" : response.reason())
                : response.reason();
        ResultRecord record = new ResultRecord(
                startedDateTime, elapsedMs, attempt.url(),
                attempt.method() == null || attempt.method().isEmpty()
                        ? template.method() : attempt.method(),
                status, statusText, response.location(),
                finding, classification.reasonCode(), classification.reason(),
                classification.evidence(), classification.summary(),
                attempt.group(), attempt.id(),
                requestSummary.headers(), requestSummary.mime(),
                requestSummary.queryParams(), requestSummary.bodyLen(),
                responseSummary.headers(), responseSummary.mime(),
                response.bodyLen(), true, response.bodyHash());
        byte[] responseBytes = response.responseBytes().length == 0 ? null : response.responseBytes();
        RetainedMessage message = new RetainedMessage(template.service(), requestBytes,
                responseBytes, false, false);
        int rowNumber = run.addRow(record, message, baselineRow);
        String label = finding.isEmpty() ? "ok" : finding;
        String logMessage = "[" + label + "] " + variantRequest + " "
                + attempt.group() + ":" + attempt.id();
        listener.onRow(rowNumber, variantRequest, baselineCell, variantCell, finding,
                classification.summary(), logMessage);
        return rowNumber;
    }

    private String buildSummary(ScanRun run) {
        return String.format(Locale.ROOT,
                "Sent %d requests | POSSIBLE_BYPASS %d | INTERESTING %d | EXPOSURE %d | errors %d | skipped templates %d | out-of-scope %d",
                sentRequests, run.findingsCount(), run.interestingCount(), run.exposureCount(),
                run.errorsCount(), skippedTemplates, skippedScope);
    }

    private record RequestSummary(List<ResultRecord.Header> headers, String mime,
                                  List<ResultRecord.QueryParam> queryParams, int bodyLen) {
    }

    private record ResponseSummary(List<ResultRecord.Header> headers, String mime) {
    }

    private RequestSummary summarizeRequest(byte[] requestBytes) {
        try {
            int sep = findHeaderEnd(requestBytes);
            int headerEnd = sep < 0 ? requestBytes.length : sep;
            String head = new String(requestBytes, 0, headerEnd, StandardCharsets.ISO_8859_1);
            String[] lines = head.split("\r\n", -1);
            List<ResultRecord.Header> headers = new ArrayList<>();
            String mime = "application/octet-stream";
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon > 0) {
                    String name = lines[i].substring(0, colon).trim();
                    String value = lines[i].substring(colon + 1).trim();
                    headers.add(new ResultRecord.Header(name, value));
                    if (name.equalsIgnoreCase("Content-Type")) {
                        mime = value;
                    }
                }
            }
            List<ResultRecord.QueryParam> queryParams = new ArrayList<>();
            if (lines.length > 0) {
                String[] first = lines[0].split(" ", 3);
                if (first.length > 1) {
                    String target = first[1];
                    int q = target.indexOf('?');
                    if (q >= 0) {
                        String query = target.substring(q + 1);
                        for (String pair : query.split("&")) {
                            if (pair.isEmpty()) {
                                continue;
                            }
                            int eq = pair.indexOf('=');
                            String name = eq >= 0 ? pair.substring(0, eq) : pair;
                            String value = eq >= 0 ? pair.substring(eq + 1) : "";
                            queryParams.add(new ResultRecord.QueryParam(name, value));
                        }
                    }
                }
            }
            int bodyLen = sep < 0 ? 0 : Math.max(0, requestBytes.length - sep - 4);
            return new RequestSummary(headers, mime, queryParams, bodyLen);
        } catch (Exception e) {
            return new RequestSummary(List.of(), "application/octet-stream", List.of(), 0);
        }
    }

    private ResponseSummary summarizeResponse(ScanResponse response) {
        byte[] raw = response.responseBytes();
        List<ResultRecord.Header> headers = new ArrayList<>();
        String mime = response.contentType().isEmpty() ? "text/plain" : response.contentType();
        if (raw == null || raw.length == 0) {
            return new ResponseSummary(headers, mime);
        }
        try {
            int sep = findHeaderEnd(raw);
            int headerEnd = sep < 0 ? raw.length : sep;
            String head = new String(raw, 0, headerEnd, StandardCharsets.ISO_8859_1);
            String[] lines = head.split("\r\n", -1);
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon > 0) {
                    String name = lines[i].substring(0, colon).trim();
                    String value = lines[i].substring(colon + 1).trim();
                    headers.add(new ResultRecord.Header(name, value));
                    if (name.equalsIgnoreCase("Content-Type")) {
                        mime = value;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return new ResponseSummary(headers, mime);
    }

    private static int findHeaderEnd(byte[] raw) {
        for (int i = 0; i + 3 < raw.length; i++) {
            if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                return i;
            }
        }
        return -1;
    }
}
