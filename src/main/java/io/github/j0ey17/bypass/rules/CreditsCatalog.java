package io.github.j0ey17.bypass.rules;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Curated attribution metadata loaded from bundled credits.json. */
public final class CreditsCatalog {

    public record Entry(String name, String author, String contribution, String url, String license, String sourceId) {
        public Entry {
            name = name == null ? "" : name;
            author = author == null ? "" : author;
            contribution = contribution == null ? "" : contribution;
            url = url == null ? "" : url;
            license = license == null ? "" : license;
            sourceId = sourceId == null ? "" : sourceId;
        }
    }

    public record Section(String title, List<Entry> entries) {
        public Section {
            entries = entries == null ? List.of() : List.copyOf(entries);
        }
    }

    public record Credits(String schema, String version, List<Section> sections) {
        public Credits {
            sections = sections == null ? List.of() : List.copyOf(sections);
        }

        public int entryCount() {
            int n = 0;
            for (Section section : sections) {
                n += section.entries().size();
            }
            return n;
        }
    }

    private static volatile Credits bundled;

    private CreditsCatalog() {
    }

    public static Credits bundled() {
        Credits local = bundled;
        if (local == null) {
            synchronized (CreditsCatalog.class) {
                local = bundled;
                if (local == null) {
                    local = loadResource();
                    bundled = local;
                }
            }
        }
        return local;
    }

    @SuppressWarnings("unchecked")
    private static Credits loadResource() {
        String resource = "/io/github/j0ey17/bypass/rules/credits.json";
        try (InputStream stream = CreditsCatalog.class.getResourceAsStream(resource)) {
            if (stream == null) {
                return new Credits("401-403-bypass/credits/v1", "", List.of());
            }
            String json = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            Map<String, Object> root = (Map<String, Object>) JsonParser.parse(json);
            List<Section> sections = new ArrayList<>();
            Object sectionsObj = root.get("sections");
            if (sectionsObj instanceof List<?> list) {
                for (Object item : list) {
                    Map<String, Object> sec = (Map<String, Object>) item;
                    List<Entry> entries = new ArrayList<>();
                    Object entriesObj = sec.get("entries");
                    if (entriesObj instanceof List<?> entriesList) {
                        for (Object eObj : entriesList) {
                            Map<String, Object> e = (Map<String, Object>) eObj;
                            entries.add(new Entry(str(e.get("name")), str(e.get("author")),
                                    str(e.get("contribution")), str(e.get("url")),
                                    str(e.get("license")), str(e.get("sourceId"))));
                        }
                    }
                    sections.add(new Section(str(sec.get("title")), entries));
                }
            }
            return new Credits(str(root.get("schema")), str(root.get("version")), sections);
        } catch (Exception e) {
            return new Credits("401-403-bypass/credits/v1", "", List.of());
        }
    }

    private static String str(Object value) {
        return value == null ? "" : String.valueOf(value);
    }
}
