package io.github.j0ey17.bypass;

import io.github.j0ey17.bypass.core.Classifier;
import io.github.j0ey17.bypass.core.CombinationMode;
import io.github.j0ey17.bypass.core.RateLimiter;
import io.github.j0ey17.bypass.core.ScanConfig;
import io.github.j0ey17.bypass.core.ScanEngine;
import io.github.j0ey17.bypass.core.ScanLevel;
import io.github.j0ey17.bypass.http.RawRequestBuilder;
import io.github.j0ey17.bypass.model.Attempt;
import io.github.j0ey17.bypass.model.ClassificationResult;
import io.github.j0ey17.bypass.model.FrameworkSignature;
import io.github.j0ey17.bypass.model.HttpBytes;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.model.RetainedMessage;
import io.github.j0ey17.bypass.model.ScanResponse;
import io.github.j0ey17.bypass.payload.AttemptPlan;
import io.github.j0ey17.bypass.payload.FrameworkProbes;
import io.github.j0ey17.bypass.payload.Payloads;
import io.github.j0ey17.bypass.payload.SegmentEngine;
import io.github.j0ey17.bypass.payload.UrlUtils;
import io.github.j0ey17.bypass.rules.CreditsCatalog;
import io.github.j0ey17.bypass.rules.RuleCatalog;
import io.github.j0ey17.bypass.run.RunJson;
import io.github.j0ey17.bypass.run.RunStatus;
import io.github.j0ey17.bypass.run.ScanRun;
import io.github.j0ey17.bypass.ui.NumericStringComparator;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/** Dependency-free verification harness run by the Gradle verifyCore task. */
public final class VerificationMain {

    private static int checks;

    private VerificationMain() {
    }

    public static void main(String[] args) throws Exception {
        verifyRuleCatalog();
        verifyNumericSorting();
        verifySegmentEngine();
        verifyCatalogRules();
        verifyPlanning();
        verifyClassifier();
        verifyRequestFidelity();
        verifyRunsAndSerialization();
        verifyRateLimiter();
        System.out.println("verifyCore: PASS (" + checks + " checks)");
    }

    private static void check(boolean condition, String message) {
        checks++;
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    private static void checkEquals(long actual, long expected, String label) {
        check(actual == expected, label + " expected " + expected + " but was " + actual);
    }

    private static void verifyRuleCatalog() {
        RuleCatalog.Pack pack = RuleCatalog.bundled();
        check(pack.version().equals("2.7.0"), "pack version");
        checkEquals(pack.segmentTransforms().size(), 42, "segment transform count");
        checkEquals(pack.allTransformIds().size(), 42, "unique transform ids");
        checkEquals(pack.categories().size(), 14, "category count");
        checkEquals(pack.techniques().size(), 94, "technique count");
        check(pack.rules().size() > 300, "rules present");
        Set<String> ruleIds = new HashSet<>();
        Set<String> categoryIds = new HashSet<>();
        for (RuleCatalog.Category category : pack.categories()) {
            check(!category.id().isEmpty() && !category.title().isEmpty(), "category metadata");
            check(categoryIds.add(category.id()), "unique category id: " + category.id());
        }
        Set<String> techniqueIds = new HashSet<>();
        for (RuleCatalog.Technique technique : pack.techniques()) {
            check(techniqueIds.add(technique.id()), "unique technique id: " + technique.id());
            check(categoryIds.contains(technique.category()), "technique category valid: " + technique.id());
        }
        StringBuilder displayMetadata = new StringBuilder();
        displayMetadata.append(pack.name()).append(pack.description());
        for (RuleCatalog.SegmentTransform transform : pack.segmentTransforms()) {
            check(!transform.id().isEmpty() && !transform.name().isEmpty(), "transform metadata present: " + transform.id());
            check(!transform.operation().type().isEmpty(), "transform operation present: " + transform.id());
            check(techniqueIds.contains(transform.techniqueId()), "transform technique valid: " + transform.id());
            check(Set.of("fast", "balanced", "in-depth").contains(transform.scanLevel()),
                    "transform level valid: " + transform.id());
            displayMetadata.append(transform.name()).append(transform.description())
                    .append(transform.tags()).append(transform.source());
        }
        for (RuleCatalog.Rule rule : pack.rules()) {
            check(ruleIds.add(rule.id()), "unique rule id: " + rule.id());
            check(techniqueIds.contains(rule.techniqueId()), "rule technique valid: " + rule.id());
            check(categoryIds.contains(rule.category()), "rule category valid: " + rule.id());
            check(Set.of("fast", "balanced", "in-depth").contains(rule.scanLevel()),
                    "rule level valid: " + rule.id());
            check(!rule.opType().isEmpty(), "rule operation present: " + rule.id());
            displayMetadata.append(rule.title()).append(rule.description()).append(rule.category())
                    .append(rule.techniqueId());
        }
        String lowerMeta = displayMetadata.toString().toLowerCase(java.util.Locale.ROOT);
        check(!lowerMeta.contains("agartha") && !lowerMeta.contains("volkan"),
                "runtime catalogue display metadata has no Agartha credit text");
        check(!lowerMeta.contains("legacy"), "runtime catalogue has no legacy classifications");
        check(Bypass403Extension.NAME.equals("401/403 Bypass Extension")
                && Bypass403Extension.VERSION.equals("2.7.0"),
                "stable extension name and current version");
        check(burp.api.montoya.ui.settings.SettingsPanel.class.isAssignableFrom(
                io.github.j0ey17.bypass.ui.SettingsPanel.class),
                "SettingsPanel integrates with Burp native settings");
        check(pack.transform("path.segment.encode.char.percent") != null, "known transform id");
        check(pack.transform("path.segment.encode.char.triple") != null, "new triple transform id");
        check(pack.categories().stream().noneMatch(c -> c.id().contains("legacy")), "no legacy category");

        CreditsCatalog.Credits credits = CreditsCatalog.bundled();
        check(credits.sections().size() >= 7, "credits sections present");
        check(credits.entryCount() > 50, "credits list populated");
        boolean hasAuthor = credits.sections().stream().flatMap(s -> s.entries().stream())
                .anyMatch(e -> e.author().contains("Shantanu Saxena"));
        boolean hasAgartha = credits.sections().stream().flatMap(s -> s.entries().stream())
                .anyMatch(e -> e.author().contains("Volkan Dindar"));
        check(hasAuthor && hasAgartha, "core credits present");
    }

    private static void verifyNumericSorting() {
        List<String> values = new ArrayList<>(List.of("1", "10", "100", "101", "109", "11", "110", "2", "20"));
        values.sort(new NumericStringComparator());
        check(values.equals(List.of("1", "2", "10", "11", "20", "100", "101", "109", "110")),
                "row-number column sorts numerically: " + values);
        check(new NumericStringComparator().compare("abc", "abd") < 0, "non-numeric fallback");
    }

    private static RequestTemplate sampleTemplate() {
        return new RequestTemplate("GET",
                "https://example.com/api/v5/par1/par2?testPara=1",
                "https://example.com", "/api/v5/par1/par2", "testPara=1",
                List.of("Host: example.com"), new byte[0], null, "HTTP/1.1", null);
    }

    private static void verifySegmentEngine() {
        Set<String> all = RuleCatalog.bundled().allTransformIds();
        Set<String> par1Choices = new HashSet<>();
        for (SegmentEngine.SegmentChoice c : SegmentEngine.transformedChoices("par1", all)) {
            par1Choices.add(c.value());
        }
        check(par1Choices.contains("%70ar1"), "encode position 0");
        check(par1Choices.contains("p%61r1"), "encode position 1");
        check(par1Choices.contains("pa%721"), "encode position 2");
        check(par1Choices.contains("par%31"), "encode position 3");
        check(par1Choices.contains("%70%61%72%31"), "encode all percent");
        check(par1Choices.contains("%2570ar1"), "double encode position 0");
        check(par1Choices.contains("%252570ar1"), "triple encode position 0");
        check(par1Choices.contains("%252570%252561%252572%252531"), "triple encode all");
        check(par1Choices.contains("PAR1"), "uppercase");
        check(par1Choices.contains("par1;x=1"), "matrix param");
        check(par1Choices.contains("par1;jsessionid=1"), "tomcat jsessionid");
        check(!par1Choices.contains("par1"), "identity excluded from transformed choices");
        Set<String> adminChoices = new HashSet<>();
        for (SegmentEngine.SegmentChoice c : SegmentEngine.transformedChoices("admin", all)) {
            adminChoices.add(c.value());
        }
        check(adminChoices.contains("Admin"), "first upper case mode");
        check(adminChoices.contains("admiN"), "last upper case mode");
        check(adminChoices.contains("aDmin"), "invert each case mode");
        check(adminChoices.contains("AdMiN"), "alternating case mode");

        Set<String> v5Choices = new HashSet<>();
        for (SegmentEngine.SegmentChoice c : SegmentEngine.transformedChoices("v5", all)) {
            v5Choices.add(c.value());
        }
        for (String expected : List.of("v0", "v1", "v2", "v3", "v4", "beta", "internal", "latest",
                "v1.0", "v1beta1", "rc", "preview", "canary", "dev", "test", "staging", "current", "default")) {
            check(v5Choices.contains(expected), "version swap " + expected);
        }
        check(!v5Choices.contains("v5"), "current version excluded");

        Set<String> two = Set.of("path.segment.encode.all.percent", "path.segment.case.upper");
        RequestTemplate template = sampleTemplate();
        checkEquals(SegmentEngine.countRaw(template.path(), two, CombinationMode.SINGLE), 8, "single raw count");
        checkEquals(SegmentEngine.countRaw(template.path(), two, CombinationMode.PAIRWISE), 32, "pairwise raw count");
        checkEquals(SegmentEngine.countRaw(template.path(), two, CombinationMode.FULL), 80, "full raw count");

        List<String> singleUrls = collectUrls(template, two, CombinationMode.SINGLE);
        checkEquals(singleUrls.size(), 8, "single emitted URLs");
        check(new HashSet<>(singleUrls).size() == 8, "single URLs unique");
        check(singleUrls.contains("https://example.com/api/v5/%70%61%72%31/par2?testPara=1"),
                "single segment transformed, others and query preserved");
        check(singleUrls.contains("https://example.com/API/v5/par1/par2?testPara=1"),
                "single uppercase segment");
        for (String url : singleUrls) {
            check(url.endsWith("?testPara=1"), "query preserved: " + url);
            check(UrlUtils.parseTarget(url, "GET").netloc().equals("example.com"), "host preserved: " + url);
        }
        List<String> pairUrls = collectUrls(template, two, CombinationMode.PAIRWISE);
        checkEquals(pairUrls.size(), 32, "pairwise emitted URLs");
        check(new HashSet<>(pairUrls).size() == 32, "pairwise URLs unique");
        check(pairUrls.contains("https://example.com/API/v5/%70%61%72%31/par2?testPara=1"),
                "pairwise transforms two segments only");
        List<String> fullUrls = collectUrls(template, two, CombinationMode.FULL);
        checkEquals(fullUrls.size(), 80, "full emitted URLs");
        check(new HashSet<>(fullUrls).size() == 80, "full URLs unique");
        check(fullUrls.contains("https://example.com/API/V5/PAR1/PAR2?testPara=1"),
                "full transforms all segments");
        for (String url : fullUrls) {
            check(url.endsWith("?testPara=1"), "full query preserved");
            check(!url.equals("https://example.com/api/v5/par1/par2?testPara=1"),
                    "full excludes all-identity variant");
        }
        RequestTemplate deep = new RequestTemplate("GET",
                "https://example.com/a/b/c/d/e/f/g/h?x=1", "https://example.com",
                "/a/b/c/d/e/f/g/h", "x=1", List.of("Host: example.com"), new byte[0],
                null, "HTTP/1.1", null);
        long start = System.nanoTime();
        SegmentEngine.AttemptIterator iterator = new SegmentEngine.AttemptIterator(deep, all, CombinationMode.FULL);
        check(iterator.hasNext(), "deep full iterator has first item");
        iterator.next();
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        check(elapsedMs < 1000, "lazy full iterator first item should be fast, took " + elapsedMs + "ms");
        long streamStart = System.nanoTime();
        List<String> streamed = collectUrls(template, two, CombinationMode.FULL);
        long streamMs = (System.nanoTime() - streamStart) / 1_000_000L;
        checkEquals(streamed.size(), 80, "streamed full count");
        check(streamMs < 1000, "streaming 80 full combinations should be fast, took " + streamMs + "ms");
        RequestTemplate root = new RequestTemplate("GET", "https://example.com/?a=1",
                "https://example.com", "/", "a=1", List.of("Host: example.com"),
                new byte[0], null, "HTTP/1.1", null);
        check(!new SegmentEngine.AttemptIterator(root, all, CombinationMode.SINGLE).hasNext(),
                "root has no segment transforms");
        SegmentEngine.PathParts trailing = SegmentEngine.splitPath("/admin/");
        check(trailing.trailingSlash() && trailing.segments().equals(List.of("admin")),
                "trailing slash tokenized");
        check(SegmentEngine.rebuildPath(trailing, List.of("%61dmin")).equals("/%61dmin/"),
                "trailing slash preserved");
        System.out.println("segment engine checks: full-80 stream=" + streamMs + "ms, deep-full first-item=" + elapsedMs + "ms");
    }

    private static List<String> collectUrls(RequestTemplate template, Set<String> transforms, CombinationMode mode) {
        List<String> urls = new ArrayList<>();
        SegmentEngine.AttemptIterator iterator = new SegmentEngine.AttemptIterator(template, transforms, mode);
        while (iterator.hasNext()) {
            Attempt attempt = iterator.next();
            urls.add(attempt.url());
            check(attempt.group().equals("path.segment"), "segment group id");
        }
        return urls;
    }

    private static void verifyCatalogRules() {
        RuleCatalog.Pack pack = RuleCatalog.bundled();
        checkEquals(FrameworkProbes.PROBES.size(), 115, "framework probes");
        checkEquals(FrameworkProbes.BASELINE_PATHS.size(), 2, "framework baselines");
        Set<String> probePaths = new HashSet<>();
        for (FrameworkProbes.Probe probe : FrameworkProbes.PROBES) {
            probePaths.add(probe.path());
        }
        checkEquals(probePaths.size(), 115, "unique framework probe paths");
        checkEquals(pack.rules().stream().filter(r -> r.id().startsWith("path.whole.normalization.")).count(),
                42, "normalization rules");
        checkEquals(pack.rules().stream().filter(r -> r.id().startsWith("path.framework.")).count(),
                24, "framework path rules");
        checkEquals(pack.rules().stream().filter(r -> r.id().startsWith("path.whole.corpus.")).count(),
                9, "corpus list rules");

        RequestTemplate template = new RequestTemplate("GET", "https://example.com/api/v1/users?id=1",
                "https://example.com", "/api/v1/users", "id=1", List.of("Host: example.com"),
                new byte[0], null, "HTTP/1.1", null);
        for (RuleCatalog.Rule rule : pack.rules()) {
            if ("probe_list".equals(rule.opType())) {
                continue;
            }
            List<Attempt> attempts = Payloads.buildRuleAttempts(rule, template, true);
            checkEquals(Payloads.countRule(rule, template, true), attempts.size(),
                    "count matches stream for " + rule.id());
            for (Attempt attempt : attempts) {
                check(attempt.url().startsWith("https://example.com/"),
                        "rule URL starts with origin slash: " + rule.id() + " -> " + attempt.url());
                check(UrlUtils.parseTarget(attempt.url(), attempt.method()).netloc().equals("example.com"),
                        "rule URL keeps host: " + rule.id() + " -> " + attempt.url());
            }
        }
        RuleCatalog.Rule doubleSlash = pack.rule("path.whole.normalization.double-slash");
        List<Attempt> normAttempts = Payloads.buildRuleAttempts(doubleSlash, template, true);
        check(normAttempts.size() == 1
                && normAttempts.get(0).url().equals("https://example.com/api/v1//users?id=1"),
                "normalization template expansion");
        RuleCatalog.Rule xff = pack.rule("header.x-forwarded-for");
        List<Attempt> xffAttempts = Payloads.buildRuleAttempts(xff, template, true);
        check(xffAttempts.size() == 1 && "127.0.0.1".equals(xffAttempts.get(0).headers().get("x-forwarded-for")),
                "header rule value expansion");
        RuleCatalog.Rule override = pack.rule("header.url-override.extra.base-url");
        List<Attempt> overrideAttempts = Payloads.buildRuleAttempts(override, template, true);
        check(overrideAttempts.size() == 1
                        && "/api/v1/users?id=1".equals(overrideAttempts.get(0).headers().get("base-url")),
                "url override header expansion");
    }

    private static void verifyPlanning() {
        RequestTemplate template = sampleTemplate();
        RuleCatalog.Pack pack = RuleCatalog.bundled();
        ScanConfig config = ScanConfig.defaults();
        long expected = SegmentEngine.countRaw(template.path(), config.enabledSegmentTransforms(),
                config.combinationMode());
        for (RuleCatalog.Rule rule : pack.rules()) {
            if ("probe_list".equals(rule.opType()) || !config.includesRuleLevel(rule.scanLevel())) {
                continue;
            }
            expected += Payloads.countRule(rule, template, config.safeMethods());
        }
        checkEquals(AttemptPlan.countTemplate(template, config), expected, "analytic template count");
        checkEquals(AttemptPlan.countPlan(List.of(template), config), expected + 1,
                "analytic plan count includes baseline");
        checkEquals(ScanEngine.countPlan(List.of(template), config), expected + 1, "ScanEngine countPlan");
        check(!config.probesEnabled(), "Balanced scan does not enable exposure probes");

        ScanConfig deep = new ScanConfig(ScanLevel.IN_DEPTH, true, true, CombinationMode.SINGLE, 5.0, 0, 0);
        check(deep.probesEnabled(), "In-Depth scan enables exposure probes");
        long deepExpected = 1;
        deepExpected += SegmentEngine.countRaw(template.path(), deep.enabledSegmentTransforms(),
                deep.combinationMode());
        for (RuleCatalog.Rule rule : pack.rules()) {
            if ("probe_list".equals(rule.opType()) || !deep.includesRuleLevel(rule.scanLevel())) {
                continue;
            }
            deepExpected += Payloads.countRule(rule, template, deep.safeMethods());
        }
        deepExpected += FrameworkProbes.PROBES.size() + FrameworkProbes.BASELINE_PATHS.size();
        checkEquals(AttemptPlan.countPlan(List.of(template), deep), deepExpected,
                "In-Depth count includes exposure probes + baselines");

        ScanConfig capped = new ScanConfig(ScanLevel.BALANCED, true, true, CombinationMode.FULL, 5.0, 0, 10);
        checkEquals(AttemptPlan.countPlan(List.of(template), capped), 10, "max cap applies to full mode");

        ScanConfig fast = new ScanConfig(ScanLevel.FAST, true, true, CombinationMode.SINGLE, 5.0, 0, 0);
        long analyticFast = AttemptPlan.countTemplate(template, fast);
        long streamed = 0;
        Set<String> keys = new HashSet<>();
        java.util.Iterator<Attempt> iterator = AttemptPlan.stream(template, fast);
        while (iterator.hasNext()) {
            Attempt attempt = iterator.next();
            check(keys.add(Payloads.variantKey(attempt, template)),
                    "per-template variant dedupe removes duplicates: " + attempt.id());
            streamed++;
        }
        check(streamed > 0, "fast stream emits attempts");
        check(streamed <= analyticFast, "dedupe stream count <= analytic upper bound");
        System.out.println("planning checks: Fast analytic=" + analyticFast + " streamed=" + streamed
                + ", Balanced template=" + expected + ", In-Depth plan=" + deepExpected);
    }

    private static ScanResponse response(Integer status, String location, String body) {
        byte[] bodyBytes = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        byte[] raw = ("HTTP/1.1 " + status + " X\r\nContent-Type: text/plain\r\n\r\n" + body)
                .getBytes(StandardCharsets.UTF_8);
        return new ScanResponse(true, status, "X", location, raw, bodyBytes,
                "text/plain", HttpBytes.sha256Hex16(bodyBytes));
    }

    private static void verifyClassifier() {
        ScanResponse baseline403 = response(403, "", "deny");
        check(Classifier.classifyFinding(baseline403, response(200, "", "ok"))
                .equals(Classifier.POSSIBLE_BYPASS), "200 vs 403 is bypass");
        check(Classifier.classifyFinding(baseline403, response(200, "", "deny")).isEmpty(),
                "same body hash is suppressed");
        check(Classifier.classifyFinding(baseline403, response(302, "https://x/login", "x"))
                .equals(Classifier.INTERESTING), "login redirect is INTERESTING");
        check(Classifier.classifyFinding(baseline403, response(302, "https://x/admin", "x"))
                .equals(Classifier.POSSIBLE_BYPASS), "non-login redirect is POSSIBLE_BYPASS");
        check(Classifier.classifyFinding(baseline403, response(500, "", "err"))
                .equals(Classifier.INTERESTING), "500 is INTERESTING");
        check(Classifier.classifyFinding(response(200, "", "ok"), response(201, "", "new")).isEmpty(),
                "non-401/403 baseline yields nothing");

        ClassificationResult detailed = Classifier.classifyFindingDetailed(baseline403,
                response(302, "https://x/login", "x"));
        check(detailed.finding().equals(Classifier.INTERESTING), "detailed redirect finding");
        check(detailed.reasonCode().equals("redirect-login-hint"), "detailed reason code");
        check(detailed.reason().contains("login") && detailed.evidence().contains("variant 302"),
                "detailed reason/evidence text");
        check(detailed.summary().contains("/login"), "detailed summary includes location");
        ClassificationResult bypass = Classifier.classifyFindingDetailed(baseline403,
                response(200, "", "ok"));
        check(bypass.finding().equals(Classifier.POSSIBLE_BYPASS)
                && bypass.reasonCode().equals("2xx-different-body")
                && bypass.summary().contains("body differs"), "detailed bypass reason/summary");
        ClassificationResult notFlagged = Classifier.classifyFindingDetailed(baseline403,
                response(403, "", "deny"));
        check(!notFlagged.isFinding() && notFlagged.reasonCode().equals("status-not-flagged"),
                "detailed not-flagged");
        ClassificationResult clientError = Classifier.classifyFindingDetailed(baseline403,
                response(400, "", "bad request body"));
        check(clientError.finding().equals(Classifier.INTERESTING)
                && clientError.reasonCode().equals("client-error-review")
                && clientError.summary().contains("client error (review)")
                && clientError.reason().toLowerCase().contains("low-confidence"),
                "400 client-error review classification");
        ClassificationResult methodReview = Classifier.classifyFindingDetailed(baseline403,
                response(405, "", "method not allowed"));
        check(methodReview.finding().equals(Classifier.INTERESTING)
                && methodReview.reasonCode().equals("method-not-allowed-review"),
                "405 method-not-allowed review classification");
        ClassificationResult notFound = Classifier.classifyFindingDetailed(baseline403,
                response(404, "", "not found"));
        check(!notFound.isFinding() && notFound.reasonCode().equals("status-not-flagged"),
                "404 remains not flagged");

        Map<String, FrameworkSignature> fw = new LinkedHashMap<>();
        fw.put("root", new FrameworkSignature(200, "root-hash"));
        fw.put("notfound", new FrameworkSignature(200,
                HttpBytes.sha256Hex16("same-hash".getBytes(StandardCharsets.UTF_8))));
        check(Classifier.classifyFramework(response(200, "", "same-hash"), fw).isEmpty(),
                "soft-404 suppression");
        ClassificationResult fwSuppressed = Classifier.classifyFrameworkDetailed(
                response(200, "", "same-hash"), fw);
        check(!fwSuppressed.isFinding()
                && fwSuppressed.reasonCode().equals("framework-suppressed-soft404"),
                "framework suppression reason");
        check(Classifier.classifyFramework(response(200, "", "new-hash"), fw)
                .equals(Classifier.EXPOSURE), "framework exposure");
        check(Classifier.classifyFrameworkDetailed(response(200, "", "new-hash"), fw)
                .summary().contains("exposure"), "framework exposure summary");
        check(Classifier.classifyFramework(response(304, "", "x"), fw).isEmpty(),
                "304 suppressed");
        check(Classifier.classifyFramework(response(500, "", "x"), fw)
                .equals(Classifier.INTERESTING), "framework 500 interesting");
    }

    private static void verifyRequestFidelity() {
        List<String> headers = List.of("Host: virtual.example", "Content-Type: application/octet-stream");
        RequestTemplate template = new RequestTemplate("POST", "https://example.com/admin", "https://example.com",
                "/admin", "", headers, new byte[]{(byte) 0xff, 0x00, 0x41}, null, "HTTP/1.1", null);
        Attempt attempt = new Attempt("test", "test:1", "test", "https://example.com/admin?x=1",
                "POST", Map.of(), List.of(), false, "", "", null);
        String raw = new String(RawRequestBuilder.build(template, attempt), StandardCharsets.ISO_8859_1);
        check(raw.startsWith("POST /admin?x=1 HTTP/1.1\r\n"), "request line");
        check(raw.contains("Host: virtual.example\r\n"), "Host preserved");
        check(raw.contains("Content-Length: 3\r\n"), "Content-Length computed");
        check(raw.contains("\r\n\r\n") && raw.length() > 4, "body present");
        byte[] rawBytes = RawRequestBuilder.build(template, attempt);
        byte[] body = java.util.Arrays.copyOfRange(rawBytes, rawBytes.length - 3, rawBytes.length);
        check(java.util.Arrays.equals(body, new byte[]{(byte) 0xff, 0x00, 0x41}), "binary body preserved");

        Attempt overrideHost = new Attempt("header", "header:host", "host", "https://example.com/admin",
                "POST", Map.of("host", "localhost"), List.of(), false, "", "", null);
        String overridden = new String(RawRequestBuilder.build(template, overrideHost), StandardCharsets.ISO_8859_1);
        check(overridden.contains("host: localhost\r\n"), "Host override applied");
        check(!overridden.contains("virtual.example"), "old Host replaced");

        Attempt removeHost = new Attempt("header", "header:host-remove", "remove host",
                "https://example.com/admin", "POST", Map.of(), List.of("host"), false, "", "", null);
        String removed = new String(RawRequestBuilder.build(template, removeHost), StandardCharsets.ISO_8859_1);
        check(!removed.toLowerCase().contains("\r\nhost:"), "Host removed when requested");

        RequestTemplate emptyPost = new RequestTemplate("POST", "https://example.com/admin", "https://example.com",
                "/admin", "", List.of("Host: example.com"), new byte[0], null, "HTTP/1.1", null);
        String emptyRaw = new String(RawRequestBuilder.build(emptyPost,
                Attempt.simple("test", "test", "test", "https://example.com/admin", "POST")),
                StandardCharsets.ISO_8859_1);
        check(emptyRaw.contains("Content-Length: 0\r\n"), "empty POST gets Content-Length 0");

        String chunked = "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        check(new String(HttpBytes.dechunk(chunked.getBytes(StandardCharsets.ISO_8859_1)),
                StandardCharsets.ISO_8859_1).equals("Wikipedia"), "chunked decoder");
        check(UrlUtils.urlWithPath(UrlUtils.parseTarget("https://example.com/admin?a=1", "GET"),
                "%2fadmin").equals("https://example.com/%2fadmin?a=1"), "leading slash fix");

        RequestTemplate a = new RequestTemplate("GET", "https://example.com/a", "https://example.com",
                "/a", "", List.of("Authorization: one"), "x".getBytes(StandardCharsets.UTF_8),
                null, "HTTP/1.1", null);
        RequestTemplate b = new RequestTemplate("GET", "https://example.com/a", "https://example.com",
                "/a", "", List.of("Authorization: two"), "different".getBytes(StandardCharsets.UTF_8),
                null, "HTTP/1.1", null);
        check(a.queueKey().equals("GET|https://example.com/a"), "queueKey format is METHOD|URL");
        check(a.queueKey().equals(b.queueKey()),
                "queueKey ignores headers and body for same method + URL");
        RequestTemplate post = new RequestTemplate("POST", "https://example.com/a", "https://example.com",
                "/a", "", List.of("Authorization: one"), "x".getBytes(StandardCharsets.UTF_8),
                null, "HTTP/1.1", null);
        check(!a.queueKey().equals(post.queueKey()), "queueKey distinguishes method");
        RequestTemplate otherUrl = new RequestTemplate("GET", "https://example.com/b", "https://example.com",
                "/b", "", List.of("Authorization: one"), "x".getBytes(StandardCharsets.UTF_8),
                null, "HTTP/1.1", null);
        check(!a.queueKey().equals(otherUrl.queueKey()), "queueKey distinguishes URL");
    }

    private static void verifyRunsAndSerialization() {
        List<ResultRecord.Header> reqHeaders = List.of(new ResultRecord.Header("Host", "example.com"));
        List<ResultRecord.Header> respHeaders = List.of(new ResultRecord.Header("Content-Type", "text/plain"));
        List<ResultRecord.QueryParam> query = List.of(new ResultRecord.QueryParam("id", "1"));
        ResultRecord finding = new ResultRecord("2026-12-31T00:00:00.000Z", 12,
                "https://example.com/admin", "GET", 200, "OK", "", Classifier.POSSIBLE_BYPASS,
                "2xx-different-body", "Variant returned 200 with a different body.",
                "variant 200 (2 B, hash abcd); baseline 403 (4 B, hash efgh).",
                "200 vs 403 · body differs", "normalization", "normalization:trailing-slash",
                reqHeaders, "text/plain", query, 0, respHeaders, "text/plain", 2, true, "hash");
        ResultRecord baseline = new ResultRecord("2026-12-31T00:00:00.000Z", 10,
                "https://example.com/admin", "GET", 403, "Forbidden", "", "",
                "baseline", "Baseline request", "baseline 403", "Baseline 403",
                "baseline", "baseline", reqHeaders, "text/plain", List.of(), 0,
                respHeaders, "text/plain", 4, true, "basehash");

        String encoded = RunJson.encodeRow(finding, 7);
        RunJson.RowData decoded = RunJson.decodeRow(encoded);
        checkEquals(decoded.baselineRow(), 7, "row baseline link round-trip");
        check(decoded.record().url().equals(finding.url()), "row url round-trip");
        check(decoded.record().finding().equals(Classifier.POSSIBLE_BYPASS), "row finding round-trip");
        check(decoded.record().reasonCode().equals("2xx-different-body"), "row reason code round-trip");
        check(decoded.record().evidence().equals(finding.evidence()), "row evidence round-trip");
        checkEquals(decoded.record().requestHeaders().size(), 1, "row headers round-trip");
        checkEquals(decoded.record().queryParams().size(), 1, "row query params round-trip");
        checkEquals(decoded.record().responseBodyLen(), 2, "row response length round-trip");

        byte[] rawReq = "GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        byte[] rawResp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
                .getBytes(StandardCharsets.ISO_8859_1);
        ScanRun run = new ScanRun(3, "Run #3", "2027-01-01T00:00:00.000Z");
        run.setConfig("Rate 5/s", "{}");
        run.setPlannedRequests(10);
        int row1 = run.addRow(finding, new RetainedMessage(null, rawReq, rawResp, false, false), 7);
        checkEquals(row1, 1, "run row numbering");
        check(run.resultForRow(1).equals(finding), "run stores result metadata");
        checkEquals(run.baselineRowFor(1), 7, "run stores baseline link");
        check(run.retainedForRow(1).requestBytes().length == rawReq.length
                && run.retainedForRow(1).responseBytes().length == rawResp.length,
                "run retains full request and response bytes");
        checkEquals(run.findingsCount(), 1, "run finding count");
        run.addRow(baseline, new RetainedMessage(null, rawReq, rawResp, false, false), 0);
        checkEquals(run.baselineRowFor(2), 2, "baseline row links to itself");
        run.setRunStats(5, 1, 2, 123);
        run.finish(RunStatus.COMPLETED, "2027-01-01T00:00:01.000Z");
        check(run.status() == RunStatus.COMPLETED && run.sentRequests() == 5
                && run.skippedTemplates() == 1 && run.skippedScope() == 2,
                "run lifecycle stats");
        String configJson = RunJson.encodeConfig(ScanConfig.defaults());
        check(configJson.contains("\"scanLevel\":\"balanced\"")
                && configJson.contains("\"combinationMode\":\"single\""),
                "config snapshot JSON");
    }

    private static void verifyRateLimiter() {
        AtomicBoolean stop = new AtomicBoolean(false);
        RateLimiter limiter = new RateLimiter(100.0, 0);
        check(limiter.waitIfNeeded(stop::get), "first rate limiter slot");
        stop.set(true);
        check(!limiter.waitIfNeeded(stop::get), "rate limiter honours stop");
        RateLimiter noLimit = new RateLimiter(0, 0);
        check(noLimit.waitIfNeeded(() -> false), "unlimited rate limiter");
    }
}
