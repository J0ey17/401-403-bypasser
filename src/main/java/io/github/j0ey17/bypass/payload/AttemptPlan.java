package io.github.j0ey17.bypass.payload;

import io.github.j0ey17.bypass.core.ScanConfig;
import io.github.j0ey17.bypass.model.Attempt;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.rules.RuleCatalog;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Streaming attempt planner: executes catalog rules lazily for the selected
 * scan level and suppresses byte-identical variants within one template.
 */
public final class AttemptPlan {

    private AttemptPlan() {
    }

    /** Counts all non-probe catalog rules for a template. */
    public static long countTemplate(RequestTemplate template, ScanConfig config) {
        long total = SegmentEngine.countRaw(template.path(),
                config.enabledSegmentTransforms(), config.combinationMode());
        for (RuleCatalog.Rule rule : RuleCatalog.bundled().rules()) {
            if ("probe_list".equals(rule.opType())) {
                continue;
            }
            if (!config.includesRuleLevel(rule.scanLevel())) {
                continue;
            }
            total = saturatingAdd(total, Payloads.countRule(rule, template, config.safeMethods()));
        }
        return total;
    }

    public static long countPlan(List<RequestTemplate> templates, ScanConfig config) {
        long total = 0;
        Set<String> origins = new LinkedHashSet<>();
        for (RequestTemplate template : templates) {
            total = saturatingAdd(total, 1 + countTemplate(template, config));
            if (!template.origin().isEmpty()) {
                origins.add(template.origin());
            }
        }
        if (config.probesEnabled()) {
            total = saturatingAdd(total, (long) origins.size()
                    * (FrameworkProbes.PROBES.size() + FrameworkProbes.BASELINE_PATHS.size()));
        }
        if (config.maxRequests() > 0 && total > config.maxRequests()) {
            total = config.maxRequests();
        }
        return total;
    }

    /** Streams attempts for one template in deterministic order with per-template variant dedupe. */
    public static Iterator<Attempt> stream(RequestTemplate template, ScanConfig config) {
        List<Supplier<Iterator<Attempt>>> groups = new ArrayList<>();
        if (!config.enabledSegmentTransforms().isEmpty()) {
            groups.add(() -> new SegmentEngine.AttemptIterator(template,
                    config.enabledSegmentTransforms(), config.combinationMode()));
        }
        for (RuleCatalog.Rule rule : RuleCatalog.bundled().rules()) {
            if ("probe_list".equals(rule.opType()) || !config.includesRuleLevel(rule.scanLevel())) {
                continue;
            }
            groups.add(() -> Payloads.buildRuleAttempts(rule, template, config.safeMethods()).iterator());
        }
        Set<String> seen = new HashSet<>();
        Attempt baseline = new Attempt("baseline", "baseline", "baseline", template.url(),
                template.method(), Map.of(), List.of(), false, "", "", template.rawRequestCopy());
        seen.add(Payloads.variantKey(baseline, template));
        return new DedupIterator(new LazyConcatIterator(groups), seen, template);
    }

    private static long saturatingAdd(long a, long b) {
        if (a > Long.MAX_VALUE - b) {
            return Long.MAX_VALUE;
        }
        return a + b;
    }

    private static final class LazyConcatIterator implements Iterator<Attempt> {
        private final List<Supplier<Iterator<Attempt>>> suppliers;
        private int index;
        private Iterator<Attempt> current;

        private LazyConcatIterator(List<Supplier<Iterator<Attempt>>> suppliers) {
            this.suppliers = suppliers;
        }

        private void advance() {
            while ((current == null || !current.hasNext()) && index < suppliers.size()) {
                current = suppliers.get(index++).get();
            }
        }

        @Override
        public boolean hasNext() {
            advance();
            return current != null && current.hasNext();
        }

        @Override
        public Attempt next() {
            if (!hasNext()) {
                throw new NoSuchElementException();
            }
            return current.next();
        }
    }

    private static final class DedupIterator implements Iterator<Attempt> {
        private final Iterator<Attempt> delegate;
        private final Set<String> seen;
        private final RequestTemplate template;
        private Attempt next;

        private DedupIterator(Iterator<Attempt> delegate, Set<String> seen, RequestTemplate template) {
            this.delegate = delegate;
            this.seen = seen;
            this.template = template;
        }

        private void advance() {
            while (next == null && delegate.hasNext()) {
                Attempt candidate = delegate.next();
                String key = Payloads.variantKey(candidate, template);
                if (seen.add(key)) {
                    next = candidate;
                }
            }
        }

        @Override
        public boolean hasNext() {
            advance();
            return next != null;
        }

        @Override
        public Attempt next() {
            if (!hasNext()) {
                throw new NoSuchElementException();
            }
            Attempt current = next;
            next = null;
            return current;
        }
    }
}
