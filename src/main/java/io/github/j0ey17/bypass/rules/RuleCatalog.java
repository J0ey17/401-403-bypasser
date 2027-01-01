package io.github.j0ey17.bypass.rules;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Bundled declarative repertoire loaded from classpath JSON (v2 schema). */
public final class RuleCatalog {

    public record Operation(String type, List<String> values, String encoding, String mode) {
        public Operation {
            values = values == null ? List.of() : List.copyOf(values);
            encoding = encoding == null ? "" : encoding;
            mode = mode == null ? "" : mode;
        }
    }

    public record SegmentTransform(String id, String name, String description,
                                   String surface, String mechanism, List<String> tags,
                                   String risk, String profile, String source,
                                   List<String> references, Operation operation,
                                   String techniqueId, String scanLevel) {
        public SegmentTransform {
            tags = tags == null ? List.of() : List.copyOf(tags);
            references = references == null ? List.of() : List.copyOf(references);
            techniqueId = techniqueId == null ? "" : techniqueId;
            scanLevel = scanLevel == null || scanLevel.isEmpty() ? "balanced" : scanLevel;
        }
    }

    public record Category(String id, String title, String surface, String description) {
    }

    public record Technique(String id, String title, String description, String category,
                            String profile, String risk, List<String> sources,
                            List<String> cveIds, String scanLevel, String status) {
        public Technique {
            sources = sources == null ? List.of() : List.copyOf(sources);
            cveIds = cveIds == null ? List.of() : List.copyOf(cveIds);
            scanLevel = scanLevel == null || scanLevel.isEmpty() ? "balanced" : scanLevel;
        }
    }

    public record Rule(String id, String techniqueId, String category, String title,
                       String description, String surface, String mechanism,
                       String scanLevel, String profile, String risk, String source,
                       List<String> sources, List<String> cveIds,
                       Map<String, Object> operation) {
        public Rule {
            sources = sources == null ? List.of() : List.copyOf(sources);
            cveIds = cveIds == null ? List.of() : List.copyOf(cveIds);
            operation = operation == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(operation));
            scanLevel = scanLevel == null || scanLevel.isEmpty() ? "balanced" : scanLevel;
        }

        public String opType() {
            return param("type");
        }

        public String param(String key) {
            Object value = operation.get(key);
            return value == null ? "" : String.valueOf(value);
        }

        public Object rawParam(String key) {
            return operation.get(key);
        }

        public List<String> listParam(String key) {
            Object value = operation.get(key);
            List<String> out = new ArrayList<>();
            if (value instanceof List<?> list) {
                for (Object item : list) {
                    out.add(item == null ? "" : String.valueOf(item));
                }
            }
            return out;
        }

        public Map<String, String> mapParam(String key) {
            Object value = operation.get(key);
            Map<String, String> out = new LinkedHashMap<>();
            if (value instanceof Map<?, ?> map) {
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    out.put(String.valueOf(entry.getKey()), entry.getValue() == null ? "" : String.valueOf(entry.getValue()));
                }
            }
            return out;
        }

        public List<Map<String, String>> mapListParam(String key) {
            Object value = operation.get(key);
            List<Map<String, String>> out = new ArrayList<>();
            if (value instanceof List<?> list) {
                for (Object item : list) {
                    Map<String, String> m = new LinkedHashMap<>();
                    if (item instanceof Map<?, ?> map) {
                        for (Map.Entry<?, ?> e : map.entrySet()) {
                            m.put(String.valueOf(e.getKey()), e.getValue() == null ? "" : String.valueOf(e.getValue()));
                        }
                    }
                    out.add(m);
                }
            }
            return out;
        }
    }

    public record Pack(String name, String version, String updated, String description,
                       List<Category> categories, List<Technique> techniques,
                       List<SegmentTransform> segmentTransforms, List<Rule> rules) {
        public Pack {
            categories = categories == null ? List.of() : List.copyOf(categories);
            techniques = techniques == null ? List.of() : List.copyOf(techniques);
            segmentTransforms = segmentTransforms == null ? List.of()
                    : Collections.unmodifiableList(new ArrayList<>(segmentTransforms));
            rules = rules == null ? List.of() : List.copyOf(rules);
        }

        public Set<String> allTransformIds() {
            Set<String> ids = new LinkedHashSet<>();
            for (SegmentTransform transform : segmentTransforms) {
                ids.add(transform.id());
            }
            return Collections.unmodifiableSet(ids);
        }

        public SegmentTransform transform(String id) {
            for (SegmentTransform transform : segmentTransforms) {
                if (transform.id().equals(id)) {
                    return transform;
                }
            }
            return null;
        }

        public Rule rule(String id) {
            for (Rule rule : rules) {
                if (rule.id().equals(id)) {
                    return rule;
                }
            }
            return null;
        }

        public Category category(String id) {
            for (Category category : categories) {
                if (category.id().equals(id)) {
                    return category;
                }
            }
            return null;
        }
    }

    private static volatile Pack bundled;

    private RuleCatalog() {
    }

    public static Pack bundled() {
        Pack local = bundled;
        if (local == null) {
            synchronized (RuleCatalog.class) {
                local = bundled;
                if (local == null) {
                    local = loadResource();
                    bundled = local;
                }
            }
        }
        return local;
    }

    public static Pack loadResource() {
        String resource = "/io/github/j0ey17/bypass/rules/catalog.json";
        try (InputStream stream = RuleCatalog.class.getResourceAsStream(resource)) {
            if (stream == null) {
                throw new IllegalStateException("Missing bundled repertoire resource: " + resource);
            }
            String json = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            return parsePack(json);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load bundled repertoire: " + e.getMessage(), e);
        }
    }

    public static int levelRank(String level) {
        if ("fast".equalsIgnoreCase(level)) {
            return 0;
        }
        if ("in-depth".equalsIgnoreCase(level) || "deep".equalsIgnoreCase(level)) {
            return 2;
        }
        return 1;
    }

    public static Set<String> transformIdsForLevel(Pack pack, String selectedLevel) {
        int max = levelRank(selectedLevel);
        Set<String> ids = new LinkedHashSet<>();
        for (SegmentTransform transform : pack.segmentTransforms()) {
            if (levelRank(transform.scanLevel()) <= max) {
                ids.add(transform.id());
            }
        }
        return Collections.unmodifiableSet(ids);
    }

    @SuppressWarnings("unchecked")
    public static Pack parsePack(String json) {
        Map<String, Object> root = (Map<String, Object>) JsonParser.parse(json);
        Map<String, Object> packObj = (Map<String, Object>) root.get("pack");
        Map<String, Object> meta = packObj == null ? root : packObj;
        String name = str(meta.get("name"));
        String version = str(meta.get("version"));
        String updated = str(meta.get("updated"));
        String description = str(meta.get("description"));

        List<Category> categories = new ArrayList<>();
        Object categoriesObj = root.get("categories");
        if (categoriesObj instanceof List<?> list) {
            for (Object item : list) {
                Map<String, Object> c = (Map<String, Object>) item;
                categories.add(new Category(str(c.get("id")), str(c.get("title")),
                        str(c.get("surface")), str(c.get("description"))));
            }
        }

        List<Technique> techniques = new ArrayList<>();
        Object techniquesObj = root.get("techniques");
        if (techniquesObj instanceof List<?> list) {
            for (Object item : list) {
                Map<String, Object> t = (Map<String, Object>) item;
                techniques.add(new Technique(str(t.get("id")), str(t.get("title")), str(t.get("description")),
                        str(t.get("category")), str(t.get("profile")), str(t.get("risk")),
                        stringList(t.get("sources")), stringList(t.get("cveIds")),
                        str(t.get("scanLevel")), str(t.get("status"))));
            }
        }

        List<SegmentTransform> transforms = new ArrayList<>();
        Object transformsObj = root.get("segmentTransforms");
        if (transformsObj instanceof List<?> list) {
            for (Object item : list) {
                Map<String, Object> t = (Map<String, Object>) item;
                Map<String, Object> op = (Map<String, Object>) t.get("operation");
                Operation operation = new Operation(
                        op == null ? "" : str(op.get("type")),
                        stringList(op == null ? null : op.get("values")),
                        op == null ? "" : str(op.get("encoding")),
                        op == null ? "" : str(op.get("mode")));
                transforms.add(new SegmentTransform(
                        str(t.get("id")), str(t.get("name")), str(t.get("description")),
                        str(t.get("surface")), str(t.get("mechanism")),
                        stringList(t.get("tags")), str(t.get("risk")), str(t.get("profile")),
                        str(t.get("source")), stringList(t.get("references")), operation,
                        str(t.get("techniqueId")), str(t.get("scanLevel"))));
            }
        }

        List<Rule> rules = new ArrayList<>();
        Object rulesObj = root.get("rules");
        if (rulesObj instanceof List<?> list) {
            for (Object item : list) {
                Map<String, Object> r = (Map<String, Object>) item;
                Map<String, Object> op = r.get("operation") instanceof Map<?, ?> m
                        ? (Map<String, Object>) m : Map.of();
                rules.add(new Rule(
                        str(r.get("id")), str(r.get("techniqueId")), str(r.get("category")),
                        str(r.get("title")), str(r.get("description")), str(r.get("surface")),
                        str(r.get("mechanism")), str(r.get("scanLevel")), str(r.get("profile")),
                        str(r.get("risk")), str(r.get("source")), stringList(r.get("sources")),
                        stringList(r.get("cveIds")), op));
            }
        }
        return new Pack(name, version, updated, description, categories, techniques, transforms, rules);
    }

    private static String str(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static List<String> stringList(Object value) {
        List<String> out = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                out.add(item == null ? "" : String.valueOf(item));
            }
        }
        return out;
    }
}
