package io.github.j0ey17.bypass.core;

import io.github.j0ey17.bypass.rules.RuleCatalog;

/** Three user-facing scan intensities, derived from rule likelihood/risk metadata. */
public enum ScanLevel {
    FAST("fast", "Fast Scan", "Small set of high-likelihood, low-cost checks."),
    BALANCED("balanced", "Balanced Scan", "Full classic ruleset plus common source-derived additions."),
    IN_DEPTH("in-depth", "In-Depth Scan", "All rules including aggressive, large and experimental payloads.");

    private final String id;
    private final String label;
    private final String description;

    ScanLevel(String id, String label, String description) {
        this.id = id;
        this.label = label;
        this.description = description;
    }

    public String id() {
        return id;
    }

    public String label() {
        return label;
    }

    public String description() {
        return description;
    }

    public boolean includes(String ruleLevel) {
        return RuleCatalog.levelRank(ruleLevel) <= RuleCatalog.levelRank(id);
    }

    public static ScanLevel fromId(String value) {
        if (value != null) {
            for (ScanLevel level : values()) {
                if (level.id.equalsIgnoreCase(value.trim()) || level.name().equalsIgnoreCase(value.trim())) {
                    return level;
                }
            }
        }
        return BALANCED;
    }

    @Override
    public String toString() {
        return label;
    }
}
