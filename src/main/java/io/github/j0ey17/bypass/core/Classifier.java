package io.github.j0ey17.bypass.core;

import io.github.j0ey17.bypass.model.ClassificationResult;
import io.github.j0ey17.bypass.model.FrameworkSignature;
import io.github.j0ey17.bypass.model.ScanResponse;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Finding classification with structured reasons/evidence ported from v1.9/v2.x. */
public final class Classifier {

    public static final String POSSIBLE_BYPASS = "POSSIBLE_BYPASS";
    public static final String INTERESTING = "INTERESTING";
    public static final String EXPOSURE = "EXPOSURE";
    private static final List<String> LOGIN_REDIRECT_HINTS = List.of(
            "login", "signin", "sign-in", "auth", "error", "denied", "forbidden", "unauth");

    private Classifier() {
    }

    public static ClassificationResult classifyFindingDetailed(ScanResponse baseline, ScanResponse result) {
        if (result == null || result.status() == null) {
            return ClassificationResult.none("no-response",
                    "No response was received for this variant.",
                    "variant: no response" + baselineEvidence(baseline), "No response");
        }
        Integer baseStatus = baseline == null ? null : baseline.status();
        String baseText = baseStatus == null ? "none" : String.valueOf(baseStatus);
        String variantText = String.valueOf(result.status());
        String evidence = variantEvidence(result) + baselineEvidence(baseline);
        if (baseStatus == null || (baseStatus != 401 && baseStatus != 403)) {
            return ClassificationResult.none("baseline-not-401-403",
                    "Baseline status (" + baseText + ") is not 401/403; variant is not classified.",
                    evidence, variantText + " vs " + baseText + " · baseline not 401/403");
        }
        int status = result.status();
        if (status >= 200 && status < 300) {
            if (!result.bodyHash().isEmpty() && !baseline.bodyHash().isEmpty()
                    && result.bodyHash().equals(baseline.bodyHash())) {
                return ClassificationResult.none("same-body-hash",
                        "Variant returned 2xx but its body hash equals the baseline; suppressed as a likely blocked/soft response.",
                        evidence, status + " vs " + baseText + " · same body hash (suppressed)");
            }
            long delta = result.bodyLen() - baseline.bodyLen();
            String deltaText = (delta >= 0 ? "+" : "") + delta + " B";
            return new ClassificationResult(POSSIBLE_BYPASS, "2xx-different-body",
                    "Variant returned " + status + " with a body different from the " + baseText
                            + " baseline.",
                    evidence + " body delta " + deltaText + ".",
                    status + " vs " + baseText + " · body differs (" + deltaText + ")");
        }
        if (status >= 300 && status < 400 && status != 304) {
            String location = result.location();
            if (location.isEmpty()) {
                return new ClassificationResult(INTERESTING, "redirect-no-location",
                        "Variant returned a redirect without a Location header.",
                        evidence, status + " vs " + baseText + " · redirect without Location");
            }
            String lower = location.toLowerCase(Locale.ROOT);
            for (String hint : LOGIN_REDIRECT_HINTS) {
                if (lower.contains(hint)) {
                    return new ClassificationResult(INTERESTING, "redirect-login-hint",
                            "Redirect Location matches the login/error hint '" + hint
                                    + "' (" + location + ").",
                            evidence, status + " -> " + shorten(location, 30)
                                    + " · login redirect hint (" + hint + ")");
                }
            }
            return new ClassificationResult(POSSIBLE_BYPASS, "redirect-candidate",
                    "Variant returned a redirect whose Location (" + location
                            + ") does not match login/error hints.",
                    evidence, status + " -> " + shorten(location, 36) + " · redirect candidate");
        }
        if (status == 400) {
            long delta = result.bodyLen() - baseline.bodyLen();
            String deltaText = (delta >= 0 ? "+" : "") + delta + " B";
            return new ClassificationResult(INTERESTING, "client-error-review",
                    "Variant returned 400 Bad Request (low-confidence review): this may be a "
                            + "malformed-payload rejection or a request that reached an application "
                            + "handler after bypassing the baseline denial. Inspect the response "
                            + "body/content-type and headers before concluding.",
                    evidence + " body delta " + deltaText + ".",
                    status + " vs " + baseText + " · client error (review)");
        }
        if (status == 405) {
            long delta = result.bodyLen() - baseline.bodyLen();
            String deltaText = (delta >= 0 ? "+" : "") + delta + " B";
            return new ClassificationResult(INTERESTING, "method-not-allowed-review",
                    "Variant returned 405 Method Not Allowed (review): the route may exist while "
                            + "the method is rejected, or the request reached a handler after the "
                            + "baseline denial. Inspect Allow and response headers/body.",
                    evidence + " body delta " + deltaText + ".",
                    status + " vs " + baseText + " · method not allowed (review)");
        }
        if (status >= 500 && status < 600) {
            return new ClassificationResult(INTERESTING, "server-error",
                    "Variant returned a " + status + " server error.",
                    evidence, status + " vs " + baseText + " · server error");
        }
        return ClassificationResult.none("status-not-flagged",
                "Variant status " + status + " is not classified as a bypass or interesting result (baseline "
                        + baseText + ").",
                evidence, status + " vs " + baseText + " · not flagged");
    }

    public static String classifyFinding(ScanResponse baseline, ScanResponse result) {
        return classifyFindingDetailed(baseline, result).finding();
    }

    public static ClassificationResult classifyFrameworkDetailed(ScanResponse result,
                                                                 Map<String, FrameworkSignature> baselines) {
        if (result == null || result.status() == null) {
            return ClassificationResult.none("no-response", "No response received for framework probe.",
                    "variant: no response", "No response");
        }
        String evidence = variantEvidence(result);
        if (baselines != null) {
            for (Map.Entry<String, FrameworkSignature> entry : baselines.entrySet()) {
                FrameworkSignature signature = entry.getValue();
                if (signature != null && signature.matches(result)) {
                    return ClassificationResult.none("framework-suppressed-soft404",
                            "Probe response matches origin baseline '" + entry.getKey()
                                    + "' (status " + signature.status() + ", same body hash); suppressed as SPA/soft-404.",
                            evidence + " matched origin baseline: " + entry.getKey()
                                    + " status " + signature.status() + " hash " + shortHash(signature.bodyHash()),
                            result.status() + " matches " + entry.getKey() + " baseline · suppressed");
                }
            }
        }
        int status = result.status();
        if (status >= 200 && status < 300) {
            return new ClassificationResult(EXPOSURE, "framework-exposure",
                    "Framework probe returned " + status + " distinct from origin root/notfound baselines.",
                    evidence + " origin baseline matches: none.", status + " vs baselines · exposure");
        }
        if (status >= 300 && status < 400 && status != 304) {
            return new ClassificationResult(INTERESTING, "framework-redirect",
                    "Framework probe returned " + status + " redirect.",
                    evidence, status + " vs baselines · redirect");
        }
        if (status >= 500 && status < 600) {
            return new ClassificationResult(INTERESTING, "server-error",
                    "Framework probe returned " + status + " server error.",
                    evidence, status + " vs baselines · server error");
        }
        return ClassificationResult.none("status-not-flagged",
                "Framework probe status " + status + " is not classified as exposure or interesting.",
                evidence, status + " vs baselines · not flagged");
    }

    public static String classifyFramework(ScanResponse result, Map<String, FrameworkSignature> baselines) {
        return classifyFrameworkDetailed(result, baselines).finding();
    }

    public static String responseCell(Integer status, int bodyLength, String location) {
        String statusText = status == null ? "N/A" : String.valueOf(status);
        int length = Math.max(0, bodyLength);
        StringBuilder sb = new StringBuilder();
        sb.append(statusText).append(" | ").append(length).append(" B");
        if (location != null && !location.isEmpty()) {
            String loc = location.trim();
            if (loc.length() > 64) {
                loc = loc.substring(0, 61) + "...";
            }
            sb.append(" | Location: ").append(loc);
        }
        return sb.toString();
    }

    private static String baselineEvidence(ScanResponse baseline) {
        if (baseline == null || baseline.status() == null) {
            return " baseline is empty.";
        }
        return " baseline " + baseline.status() + " (" + baseline.bodyLen() + " B, hash "
                + shortHash(baseline.bodyHash()) + ").";
    }

    private static String variantEvidence(ScanResponse result) {
        if (result == null || result.status() == null) {
            return "variant: no response.";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("variant ").append(result.status()).append(" (").append(result.bodyLen())
                .append(" B, hash ").append(shortHash(result.bodyHash()));
        if (!result.contentType().isEmpty()) {
            sb.append(", type ").append(result.contentType());
        }
        if (!result.location().isEmpty()) {
            sb.append(", Location ").append(result.location());
        }
        sb.append(");");
        return sb.toString();
    }

    private static String shortHash(String hash) {
        if (hash == null || hash.isEmpty()) {
            return "-";
        }
        return hash.length() <= 8 ? hash : hash.substring(0, 8);
    }

    private static String shorten(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max - 3) + "...";
    }
}
