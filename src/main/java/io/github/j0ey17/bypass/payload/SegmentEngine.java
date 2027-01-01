package io.github.j0ey17.bypass.payload;

import io.github.j0ey17.bypass.core.CombinationMode;
import io.github.j0ey17.bypass.model.Attempt;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.model.TargetInfo;
import io.github.j0ey17.bypass.rules.RuleCatalog;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.Iterator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parametric per-segment path mutation engine.
 *
 * <p>Path segments are tokenized once and each configured transform is applied
 * to one or more selected segments while all other segments and the query
 * string remain untouched. Generation is lazy/streaming so combination modes
 * do not materialize the full set of requests in memory.</p>
 */
public final class SegmentEngine {

    private static final Pattern VERSION_PATTERN = Pattern.compile("^v\\d+[A-Za-z0-9._-]*$", Pattern.CASE_INSENSITIVE);
    private static final List<Integer> VERSION_CANDIDATES = List.of(0, 1, 2, 3, 4);
    private static final List<String> VERSION_LABELS = List.of("beta", "internal", "latest");

    private SegmentEngine() {
    }

    public record PathParts(boolean leadingSlash, boolean trailingSlash, List<String> segments) {
        public PathParts {
            segments = segments == null ? List.of() : List.copyOf(segments);
        }
    }

    public record SegmentChoice(boolean identity, String transformId, String transformName,
                                String value) {
        public static SegmentChoice identity(String value) {
            return new SegmentChoice(true, "identity", "Unchanged segment", value);
        }
    }

    public static PathParts splitPath(String rawPath) {
        String path = rawPath == null || rawPath.isEmpty() ? "/" : rawPath;
        boolean leading = path.startsWith("/");
        String body = leading ? path.substring(1) : path;
        boolean trailing = body.endsWith("/") && !body.isEmpty();
        if (trailing) {
            body = body.substring(0, body.length() - 1);
        }
        List<String> segments;
        if (body.isEmpty()) {
            segments = List.of();
        } else {
            segments = List.of(body.split("/", -1));
        }
        return new PathParts(leading, trailing, segments);
    }

    public static String rebuildPath(PathParts parts, List<String> segments) {
        StringBuilder sb = new StringBuilder();
        if (parts.leadingSlash() || true) {
            sb.append('/');
        }
        sb.append(String.join("/", segments));
        if (parts.trailingSlash() && !segments.isEmpty()) {
            sb.append('/');
        }
        String result = sb.toString();
        return result.isEmpty() ? "/" : result;
    }

    /** Returns all transformed choices (identity excluded) without value deduplication. */
    public static List<SegmentChoice> transformedChoices(String segment, Set<String> enabledTransformIds) {
        if (segment == null || segment.isEmpty()) {
            return List.of();
        }
        List<SegmentChoice> choices = new ArrayList<>();
        for (RuleCatalog.SegmentTransform transform : RuleCatalog.bundled().segmentTransforms()) {
            if (enabledTransformIds != null && !enabledTransformIds.contains(transform.id())) {
                continue;
            }
            List<String> outputs = applyTransform(transform, segment);
            int variant = 0;
            for (String output : outputs) {
                variant++;
                if (output == null || output.equals(segment)) {
                    continue;
                }
                choices.add(new SegmentChoice(false,
                        transform.id() + "." + variant, transform.name(), output));
            }
        }
        return choices;
    }

    public static List<SegmentChoice> optionsWithIdentity(String segment, Set<String> enabledTransformIds) {
        List<SegmentChoice> options = new ArrayList<>();
        options.add(SegmentChoice.identity(segment));
        options.addAll(transformedChoices(segment, enabledTransformIds));
        return options;
    }

    public static List<String> applyTransform(RuleCatalog.SegmentTransform transform, String segment) {
        RuleCatalog.Operation op = transform.operation();
        String type = op.type();
        List<String> out = new ArrayList<>();
        switch (type) {
            case "encode_each" -> {
                String encoding = op.encoding() == null ? "" : op.encoding().toLowerCase(Locale.ROOT);
                for (int i = 0; i < segment.length(); i++) {
                    String ch = segment.substring(i, i + 1);
                    String encoded = switch (encoding) {
                        case "double", "double_percent" -> doubleEncode(ch);
                        case "triple", "triple_percent" -> tripleEncode(ch);
                        default -> UrlUtils.pctBytes(ch);
                    };
                    out.add(segment.substring(0, i) + encoded + segment.substring(i + 1));
                }
            }
            case "encode_all" -> {
                String encoding = op.encoding() == null ? "" : op.encoding().toLowerCase(Locale.ROOT);
                out.add(switch (encoding) {
                    case "double", "double_percent" -> doubleEncode(segment);
                    case "triple", "triple_percent" -> tripleEncode(segment);
                    default -> UrlUtils.pctBytes(segment);
                });
            }
            case "case" -> {
                String mode = op.mode() == null ? "" : op.mode();
                if ("upper".equalsIgnoreCase(mode)) {
                    out.add(segment.toUpperCase(Locale.ROOT));
                } else if ("lower".equalsIgnoreCase(mode)) {
                    out.add(segment.toLowerCase(Locale.ROOT));
                } else if ("first_upper".equalsIgnoreCase(mode)) {
                    if (!segment.isEmpty()) {
                        out.add(Character.toUpperCase(segment.charAt(0)) + segment.substring(1));
                    }
                } else if ("last_upper".equalsIgnoreCase(mode)) {
                    if (!segment.isEmpty()) {
                        out.add(segment.substring(0, segment.length() - 1)
                                + Character.toUpperCase(segment.charAt(segment.length() - 1)));
                    }
                } else if ("invert_each".equalsIgnoreCase(mode)) {
                    for (int i = 0; i < segment.length(); i++) {
                        char ch = segment.charAt(i);
                        char flipped = Character.isUpperCase(ch) ? Character.toLowerCase(ch)
                                : Character.toUpperCase(ch);
                        out.add(segment.substring(0, i) + flipped + segment.substring(i + 1));
                    }
                } else if ("alternating".equalsIgnoreCase(mode)) {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < segment.length(); i++) {
                        char ch = segment.charAt(i);
                        sb.append(i % 2 == 0 ? Character.toUpperCase(ch) : Character.toLowerCase(ch));
                    }
                    out.add(sb.toString());
                }
            }
            case "version_swap" -> {
                Matcher matcher = VERSION_PATTERN.matcher(segment);
                if (matcher.matches()) {
                    List<String> candidates = new ArrayList<>();
                    if (!op.values().isEmpty()) {
                        candidates.addAll(op.values());
                    } else {
                        for (int version : VERSION_CANDIDATES) {
                            candidates.add("v" + version);
                        }
                        candidates.addAll(VERSION_LABELS);
                    }
                    for (String candidate : candidates) {
                        if (!candidate.equalsIgnoreCase(segment)) {
                            out.add(candidate);
                        }
                    }
                }
            }
            case "append" -> {
                for (String value : op.values()) {
                    out.add(segment + value);
                }
            }
            case "prepend" -> {
                for (String value : op.values()) {
                    out.add(value + segment);
                }
            }
            default -> {
                // Unknown operation in a catalog resource: emit nothing.
            }
        }
        return out;
    }

    private static String doubleEncode(String value) {
        StringBuilder sb = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            sb.append(String.format(Locale.ROOT, "%%25%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String tripleEncode(String value) {
        StringBuilder sb = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            sb.append(String.format(Locale.ROOT, "%%2525%02x", b & 0xff));
        }
        return sb.toString();
    }

    /** Raw count of segment variants, without constructing URLs/attempts. */
    public static long countRaw(String path, Set<String> enabledTransformIds, CombinationMode mode) {
        PathParts parts = splitPath(path);
        int n = parts.segments().size();
        if (n == 0) {
            return 0;
        }
        long[] sizes = new long[n];
        int any = 0;
        for (int i = 0; i < n; i++) {
            sizes[i] = transformedChoices(parts.segments().get(i), enabledTransformIds).size();
            if (sizes[i] > 0) {
                any++;
            }
        }
        if (any == 0) {
            return 0;
        }
        CombinationMode resolved = mode == null ? CombinationMode.SINGLE : mode;
        if (resolved == CombinationMode.SINGLE) {
            long total = 0;
            for (long s : sizes) {
                total = saturatingAdd(total, s);
            }
            return total;
        }
        if (resolved == CombinationMode.PAIRWISE) {
            long total = 0;
            for (long s : sizes) {
                total = saturatingAdd(total, s);
            }
            for (int i = 0; i < n; i++) {
                for (int j = i + 1; j < n; j++) {
                    total = saturatingAdd(total, saturatingMultiply(sizes[i], sizes[j]));
                }
            }
            return total;
        }
        long product = 1;
        for (long s : sizes) {
            product = saturatingMultiply(product, saturatingAdd(s, 1));
        }
        return product <= 0 ? 0 : product - 1;
    }

    private static long saturatingAdd(long a, long b) {
        if (a > Long.MAX_VALUE - b) {
            return Long.MAX_VALUE;
        }
        return a + b;
    }

    private static long saturatingMultiply(long a, long b) {
        if (a <= 0 || b <= 0) {
            return 0;
        }
        if (a > Long.MAX_VALUE / b) {
            return Long.MAX_VALUE;
        }
        return a * b;
    }

    /** Lazy streaming iterator for all segment variants for one template. */
    public static final class AttemptIterator implements Iterator<Attempt> {
        private final RequestTemplate template;
        private final TargetInfo target;
        private final PathParts parts;
        private final CombinationMode mode;
        private final List<List<SegmentChoice>> options;
        private final List<String> baseSegments;
        private Attempt pending;
        private boolean done;

        // Single / pairwise cursors
        private int segIndex;
        private int choiceIndex = 1;
        private int phase = 0; // 0 = singles, 1 = pairs
        private int pairI = 0;
        private int pairJ = 1;
        private int pairChoiceI = 1;
        private int pairChoiceJ = 1;

        // Full odometer
        private int[] odometer;
        private boolean odometerStarted;

        public AttemptIterator(RequestTemplate template, Set<String> enabledTransformIds,
                               CombinationMode mode) {
            this.template = template;
            this.target = UrlUtils.targetFromTemplate(template);
            this.parts = splitPath(template.path());
            this.mode = mode == null ? CombinationMode.SINGLE : mode;
            this.baseSegments = new ArrayList<>(parts.segments());
            this.options = new ArrayList<>();
            for (String segment : parts.segments()) {
                options.add(optionsWithIdentity(segment, enabledTransformIds));
            }
            if (this.mode == CombinationMode.FULL) {
                this.odometer = new int[baseSegments.size()];
            }
        }

        @Override
        public boolean hasNext() {
            if (pending == null && !done) {
                pending = advance();
            }
            return pending != null;
        }

        @Override
        public Attempt next() {
            if (!hasNext()) {
                throw new NoSuchElementException();
            }
            Attempt current = pending;
            pending = null;
            return current;
        }

        private Attempt advance() {
            if (baseSegments.isEmpty()) {
                done = true;
                return null;
            }
            if (mode == CombinationMode.SINGLE) {
                Attempt single = nextSingleInternal();
                if (single == null) {
                    done = true;
                }
                return single;
            }
            if (mode == CombinationMode.PAIRWISE) {
                return nextPairwise();
            }
            return nextFull();
        }

        private Attempt nextSingleInternal() {
            while (segIndex < options.size()) {
                List<SegmentChoice> segOptions = options.get(segIndex);
                while (choiceIndex < segOptions.size()) {
                    SegmentChoice choice = segOptions.get(choiceIndex++);
                    if (choice.identity()) {
                        continue;
                    }
                    return emitSingle(segIndex, choice);
                }
                segIndex++;
                choiceIndex = 1;
            }
            return null;
        }

        private Attempt nextPairwise() {
            if (phase == 0) {
                Attempt single = nextSingleInternal();
                if (single != null) {
                    return single;
                }
                phase = 1;
            }
            int n = options.size();
            while (pairI < n) {
                while (pairJ < n) {
                    List<SegmentChoice> listI = options.get(pairI);
                    List<SegmentChoice> listJ = options.get(pairJ);
                    while (pairChoiceI < listI.size()) {
                        SegmentChoice choiceI = listI.get(pairChoiceI);
                        while (pairChoiceJ < listJ.size()) {
                            SegmentChoice choiceJ = listJ.get(pairChoiceJ++);
                            return emitPair(pairI, choiceI, pairJ, choiceJ);
                        }
                        pairChoiceJ = 1;
                        pairChoiceI++;
                    }
                    pairChoiceI = 1;
                    pairChoiceJ = 1;
                    pairJ++;
                }
                pairJ = pairI + 2;
                pairI++;
                pairChoiceI = 1;
                pairChoiceJ = 1;
            }
            done = true;
            return null;
        }

        private Attempt nextFull() {
            if (baseSegments.isEmpty()) {
                done = true;
                return null;
            }
            while (true) {
                if (!odometerStarted) {
                    odometerStarted = true;
                } else {
                    int k = odometer.length - 1;
                    while (k >= 0) {
                        odometer[k]++;
                        if (odometer[k] < options.get(k).size()) {
                            break;
                        }
                        odometer[k] = 0;
                        k--;
                    }
                    if (k < 0) {
                        done = true;
                        return null;
                    }
                }
                boolean allIdentity = true;
                for (int idx : odometer) {
                    if (idx != 0) {
                        allIdentity = false;
                        break;
                    }
                }
                if (allIdentity) {
                    continue;
                }
                List<String> mutated = new ArrayList<>(baseSegments);
                List<Integer> changedIndices = new ArrayList<>();
                List<SegmentChoice> changedChoices = new ArrayList<>();
                for (int i = 0; i < odometer.length; i++) {
                    SegmentChoice choice = options.get(i).get(odometer[i]);
                    if (!choice.identity()) {
                        mutated.set(i, choice.value());
                        changedIndices.add(i);
                        changedChoices.add(choice);
                    }
                }
                return emitCombination(mutated, changedIndices, changedChoices);
            }
        }

        private Attempt emitSingle(int index, SegmentChoice choice) {
            List<String> mutated = new ArrayList<>(baseSegments);
            mutated.set(index, choice.value());
            String path = rebuildPath(parts, mutated);
            String url = UrlUtils.urlWithPath(target, path);
            String id = "path.segment." + index + "." + choice.transformId();
            String name = choice.transformName() + " [" + baseSegments.get(index)
                    + " -> " + choice.value() + "]";
            return Attempt.simple("path.segment", id, name, url, template.method());
        }

        private Attempt emitPair(int i, SegmentChoice choiceI, int j, SegmentChoice choiceJ) {
            List<String> mutated = new ArrayList<>(baseSegments);
            mutated.set(i, choiceI.value());
            mutated.set(j, choiceJ.value());
            String path = rebuildPath(parts, mutated);
            String url = UrlUtils.urlWithPath(target, path);
            String id = "path.segment.combo." + i + "." + choiceI.transformId()
                    + "+" + j + "." + choiceJ.transformId();
            String name = "[" + baseSegments.get(i) + " -> " + choiceI.value() + "] + ["
                    + baseSegments.get(j) + " -> " + choiceJ.value() + "]";
            return Attempt.simple("path.segment", id, name, url, template.method());
        }

        private Attempt emitCombination(List<String> mutated, List<Integer> indices,
                                        List<SegmentChoice> choices) {
            String path = rebuildPath(parts, mutated);
            String url = UrlUtils.urlWithPath(target, path);
            StringBuilder id = new StringBuilder("path.segment.combo");
            StringBuilder name = new StringBuilder();
            for (int k = 0; k < indices.size(); k++) {
                int index = indices.get(k);
                SegmentChoice choice = choices.get(k);
                id.append('.').append(index).append('.').append(choice.transformId());
                if (name.length() > 0) {
                    name.append(" + ");
                }
                name.append("[").append(baseSegments.get(index)).append(" -> ")
                        .append(choice.value()).append("]");
            }
            return Attempt.simple("path.segment", id.toString(), name.toString(), url, template.method());
        }
    }
}
