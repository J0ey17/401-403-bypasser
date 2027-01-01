package io.github.j0ey17.bypass.payload;

import io.github.j0ey17.bypass.rules.RuleCatalog;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Origin-level sensitive-path probes loaded from the bundled catalogue. */
public final class FrameworkProbes {

    public record Probe(String category, String name, String path) {
    }

    public record BaselinePath(String key, String path) {
    }

    public static final List<Probe> PROBES;
    public static final List<BaselinePath> BASELINE_PATHS;

    static {
        List<Probe> probes = new ArrayList<>();
        List<BaselinePath> baselines = new ArrayList<>();
        RuleCatalog.Rule rule = RuleCatalog.bundled().rule("path.exposure.probes");
        if (rule != null) {
            for (Map<String, String> p : rule.mapListParam("probes")) {
                probes.add(new Probe(p.getOrDefault("category", ""), p.getOrDefault("name", ""),
                        p.getOrDefault("path", "")));
            }
            for (Map<String, String> b : rule.mapListParam("baselinePaths")) {
                baselines.add(new BaselinePath(b.getOrDefault("key", ""), b.getOrDefault("path", "")));
            }
        }
        PROBES = Collections.unmodifiableList(probes);
        BASELINE_PATHS = Collections.unmodifiableList(baselines);
    }

    private FrameworkProbes() {
    }
}
