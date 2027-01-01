package io.github.j0ey17.bypass.model;

/** Structured finding classification with user-facing reason and evidence. */
public record ClassificationResult(String finding, String reasonCode, String reason,
                                   String evidence, String summary) {

    public ClassificationResult {
        finding = finding == null ? "" : finding;
        reasonCode = reasonCode == null ? "" : reasonCode;
        reason = reason == null ? "" : reason;
        evidence = evidence == null ? "" : evidence;
        summary = summary == null ? "" : summary;
    }

    public boolean isFinding() {
        return !finding.isEmpty();
    }

    public static ClassificationResult none(String reasonCode, String reason,
                                            String evidence, String summary) {
        return new ClassificationResult("", reasonCode, reason, evidence, summary);
    }
}
