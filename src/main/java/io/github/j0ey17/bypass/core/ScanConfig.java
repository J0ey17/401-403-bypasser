package io.github.j0ey17.bypass.core;

import io.github.j0ey17.bypass.rules.RuleCatalog;

import java.util.Set;

/** Runtime scan options: scan level, rate-limit and combination settings. */
public record ScanConfig(
        ScanLevel scanLevel,
        boolean safeMethods,
        boolean scopeOnly,
        CombinationMode combinationMode,
        double rate,
        int delayMs,
        int maxRequests) {

    public ScanConfig {
        scanLevel = scanLevel == null ? ScanLevel.BALANCED : scanLevel;
        combinationMode = combinationMode == null ? CombinationMode.SINGLE : combinationMode;
    }

    public static ScanConfig defaults() {
        return new ScanConfig(ScanLevel.BALANCED, true, true, CombinationMode.SINGLE, 5.0, 0, 0);
    }

    /** Segment transform ids enabled for the selected scan level. */
    public Set<String> enabledSegmentTransforms() {
        return RuleCatalog.transformIdsForLevel(RuleCatalog.bundled(), scanLevel.id());
    }

    public boolean includesRuleLevel(String ruleLevel) {
        return scanLevel.includes(ruleLevel);
    }

    public boolean probesEnabled() {
        RuleCatalog.Rule probes = RuleCatalog.bundled().rule("path.exposure.probes");
        return probes != null && scanLevel.includes(probes.scanLevel());
    }

    public String summary() {
        StringBuilder sb = new StringBuilder();
        sb.append("Level ").append(scanLevel.label());
        sb.append(" · Rate ").append(rate <= 0 ? "unlimited" : rate + "/s");
        sb.append(" · Delay ").append(delayMs).append("ms");
        sb.append(" · Max ").append(maxRequests <= 0 ? "unlimited" : String.valueOf(maxRequests));
        sb.append(" · Scope ").append(scopeOnly ? "on" : "off");
        sb.append(" · Safe methods ").append(safeMethods ? "on" : "off");
        sb.append(" · Segment ").append(combinationMode.id());
        return sb.toString();
    }
}
