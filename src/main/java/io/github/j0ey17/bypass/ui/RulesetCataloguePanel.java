package io.github.j0ey17.bypass.ui;

import io.github.j0ey17.bypass.model.Attempt;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.payload.Payloads;
import io.github.j0ey17.bypass.payload.SegmentEngine;
import io.github.j0ey17.bypass.rules.RuleCatalog;

import javax.swing.JComboBox;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Catalogue tab generated from the unified rule repertoire, with examples. */
public final class RulesetCataloguePanel extends JPanel {

    private static final String SAMPLE_PATH = "/api/v5/par1/par2?testPara=1";
    private static final List<String> SAMPLE_SEGMENTS = List.of("api", "v5", "par1", "par2");
    private static final RequestTemplate SAMPLE_TEMPLATE = new RequestTemplate(
            "GET", "https://example.com" + SAMPLE_PATH, "https://example.com",
            "/api/v5/par1/par2", "testPara=1", List.of("Host: example.com"),
            new byte[0], null, "HTTP/1.1", null);

    private final JTextField searchField = new JTextField(24);
    private final JComboBox<String> categoryFilter = new JComboBox<>();
    private final JEditorPane viewer = new JEditorPane();
    private final Map<String, String> exampleCache = new HashMap<>();

    public RulesetCataloguePanel() {
        super(new BorderLayout());
        RuleCatalog.Pack pack = RuleCatalog.bundled();

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        filterBar.add(new JLabel("Search:"));
        filterBar.add(searchField);
        filterBar.add(new JLabel("Category:"));
        categoryFilter.addItem("All categories");
        for (RuleCatalog.Category category : pack.categories()) {
            categoryFilter.addItem(category.id() + " — " + category.title());
        }
        filterBar.add(categoryFilter);

        viewer.setContentType("text/html");
        viewer.setEditable(false);
        viewer.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);

        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                refresh();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                refresh();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                refresh();
            }
        });
        categoryFilter.addActionListener(e -> refresh());

        add(filterBar, BorderLayout.NORTH);
        add(new JScrollPane(viewer), BorderLayout.CENTER);
        refresh();
    }

    private void refresh() {
        RuleCatalog.Pack pack = RuleCatalog.bundled();
        String query = searchField.getText().trim().toLowerCase(Locale.ROOT);
        String selected = categoryFilter.getSelectedItem() == null ? "All categories"
                : String.valueOf(categoryFilter.getSelectedItem());
        String selectedCategory = selected.equals("All categories") ? null : selected.split(" — ")[0];

        StringBuilder html = new StringBuilder();
        html.append("<html><head><style>")
                .append("body{font-family:sans-serif;padding:8px;} ")
                .append("table{border-collapse:collapse;width:100%;} ")
                .append("td,th{border:1px solid #bbb;padding:3px 5px;vertical-align:top;font-size:11px;} ")
                .append("th{text-align:left;background:#f0f0f0;} code{font-size:11px;}</style></head><body>");
        html.append("<h2>401/403 Bypass Extension — Technique Catalogue</h2>");
        html.append("<p><b>Repertoire:</b> ").append(esc(pack.name()))
                .append(" · <b>Version:</b> ").append(esc(pack.version()))
                .append(" · <b>Updated:</b> ").append(esc(pack.updated())).append("<br>")
                .append("<b>Techniques:</b> ").append(pack.techniques().size())
                .append(" · <b>Categories:</b> ").append(pack.categories().size())
                .append(" · <b>Segment transforms:</b> ").append(pack.segmentTransforms().size())
                .append(" · <b>Rules:</b> ").append(pack.rules().size()).append("</p>");
        html.append("<p>").append(esc(pack.description())).append("</p>");

        html.append("<h3>How to read this catalogue</h3><ul>")
                .append("<li><b>Segment transformation</b> mutates <i>one path segment</i> at a time "
                        + "(e.g. <code>par1</code> → <code>%70ar1</code>). Selected transforms can be combined "
                        + "across segments using the Single/Pairwise/Full combination modes in Settings.</li>")
                .append("<li><b>Rule</b> mutates the request as a whole once per queued template: a whole-path template, "
                        + "a header/auth/method/query change or an origin-level probe. Rules run in catalog order and "
                        + "are grouped by category and scan level.</li>")
                .append("<li>Both segment transformations and rules belong to the same technique repertoire; "
                        + "categories group them, and <b>Fast / Balanced / In-Depth</b> select how many are enabled.</li>")
                .append("</ul>");

        html.append("<h3>Scan levels</h3>")
                .append("<table><tr><th>Level</th><th>What it covers</th><th>Rules</th></tr>");
        for (String level : List.of("fast", "balanced", "in-depth")) {
            String label = level;
            String desc = "";
            if (level.equals("fast")) { label = "Fast Scan"; desc = "High-likelihood, low-cost checks."; }
            if (level.equals("balanced")) { label = "Balanced Scan"; desc = "Full classic ruleset plus common source-derived additions."; }
            if (level.equals("in-depth")) { label = "In-Depth Scan"; desc = "All rules including aggressive, large and experimental payloads."; }
            long transformCount = pack.segmentTransforms().stream()
                    .filter(t -> RuleCatalog.levelRank(t.scanLevel()) <= RuleCatalog.levelRank(level)).count();
            long ruleCount = pack.rules().stream()
                    .filter(r -> RuleCatalog.levelRank(r.scanLevel()) <= RuleCatalog.levelRank(level)).count();
            html.append("<tr><td><b>").append(esc(label)).append("</b></td><td>").append(esc(desc))
                    .append("</td><td>").append(transformCount + ruleCount).append("</td></tr>");
        }
        html.append("</table>");

        html.append("<h3>Categories</h3>");
        html.append("<table><tr><th>Category</th><th>Description</th><th>Techniques</th></tr>");
        for (RuleCatalog.Category c : pack.categories()) {
            if (selectedCategory != null && !selectedCategory.equals(c.id())) {
                continue;
            }
            long count = pack.techniques().stream().filter(t -> c.id().equals(t.category())).count();
            html.append("<tr><td><b>").append(esc(c.title())).append("</b><br><code>")
                    .append(esc(c.id())).append("</code></td><td>").append(esc(c.description()))
                    .append("</td><td>").append(count).append("</td></tr>");
        }
        html.append("</table>");

        html.append("<h3>Rules</h3>");
        html.append("<table><tr><th>Rule</th><th>Category</th><th>Level</th><th>Technique</th>")
                .append("<th>Representative example</th><th>Sources / CVEs</th></tr>");
        int matches = 0;
        for (RuleCatalog.Rule rule : pack.rules()) {
            if (selectedCategory != null && !selectedCategory.equals(rule.category())) {
                continue;
            }
            if (!matchesQuery(query, rule.id(), rule.title(), rule.description(), rule.category(),
                    rule.techniqueId(), rule.scanLevel(), String.join(" ", rule.sources()),
                    String.join(" ", rule.cveIds()))) {
                continue;
            }
            matches++;
            html.append("<tr><td><b>").append(esc(rule.title())).append("</b><br><code>")
                    .append(esc(rule.id())).append("</code><br><i>").append(esc(rule.description()))
                    .append("</i></td><td><code>").append(esc(rule.category())).append("</code></td><td>")
                    .append(esc(rule.scanLevel())).append("</td><td><code>")
                    .append(esc(rule.techniqueId())).append("</code></td><td><code>")
                    .append(esc(exampleForRule(rule))).append("</code></td><td>")
                    .append(esc(String.join(", ", rule.sources())))
                    .append(rule.cveIds().isEmpty() ? "" : "<br>" + esc(String.join(", ", rule.cveIds())))
                    .append("</td></tr>");
        }
        if (matches == 0) {
            html.append("<tr><td colspan=\"6\">No matching rules.</td></tr>");
        }
        html.append("</table>");

        html.append("<h3>Segment transformations</h3>");
        html.append("<table><tr><th>Transform</th><th>Description</th><th>Representative example</th>")
                .append("<th>Level</th><th>Risk/Profile</th></tr>");
        for (RuleCatalog.SegmentTransform t : pack.segmentTransforms()) {
            if (selectedCategory != null && !"path.segment".equals(selectedCategory)) {
                continue;
            }
            if (!matchesQuery(query, t.id(), t.name(), t.description(), t.scanLevel(), t.techniqueId())) {
                continue;
            }
            html.append("<tr><td><b>").append(esc(t.name())).append("</b><br><code>")
                    .append(esc(t.id())).append("</code></td><td>").append(esc(t.description()))
                    .append("</td><td><code>").append(esc(exampleForTransform(t))).append("</code></td><td>")
                    .append(esc(t.scanLevel())).append("</td><td>")
                    .append(esc(t.risk() + " / " + t.profile())).append("</td></tr>");
        }
        html.append("</table>");
        html.append("<h3>License</h3>");
        html.append("<p>MIT License — Shantanu Saxena.</p>");
        html.append("</body></html>");
        viewer.setText(html.toString());
        viewer.setCaretPosition(0);
    }

    private String exampleForTransform(RuleCatalog.SegmentTransform transform) {
        Set<String> onlyThis = Set.of(transform.id());
        for (String segment : SAMPLE_SEGMENTS) {
            List<SegmentEngine.SegmentChoice> choices = SegmentEngine.transformedChoices(segment, onlyThis);
            if (!choices.isEmpty()) {
                List<String> parts = new ArrayList<>();
                for (int i = 0; i < Math.min(3, choices.size()); i++) {
                    parts.add(segment + " -> " + choices.get(i).value());
                }
                if (choices.size() > 3) {
                    parts.add("…");
                }
                return String.join(", ", parts);
            }
        }
        return "(no change on sample segments)";
    }

    private String exampleForRule(RuleCatalog.Rule rule) {
        String cached = exampleCache.get(rule.id());
        if (cached != null) {
            return cached;
        }
        String result;
        if ("probe_list".equals(rule.opType())) {
            List<String> probes = new ArrayList<>();
            for (Map<String, String> p : rule.mapListParam("probes")) {
                probes.add("GET " + p.getOrDefault("path", ""));
                if (probes.size() == 3) {
                    break;
                }
            }
            result = probes.isEmpty() ? "(no probes)" : String.join(" · ", probes) + " …";
        } else {
            List<Attempt> attempts = Payloads.buildRuleAttempts(rule, SAMPLE_TEMPLATE, true);
            if (attempts.isEmpty()) {
                result = "(no attempt)";
            } else {
                List<String> parts = new ArrayList<>();
                for (int i = 0; i < Math.min(2, attempts.size()); i++) {
                    Attempt a = attempts.get(i);
                    String url = a.url().replace("https://example.com", "");
                    StringBuilder sb = new StringBuilder();
                    sb.append(a.method() == null || a.method().isEmpty() ? "GET" : a.method()).append(' ').append(url);
                    if (!a.headers().isEmpty()) {
                        Map.Entry<String, String> first = a.headers().entrySet().iterator().next();
                        sb.append(" + ").append(first.getKey()).append(": ").append(first.getValue());
                        if (a.headers().size() > 1) {
                            sb.append(" (+").append(a.headers().size() - 1).append(")");
                        }
                    }
                    if (!a.removeHeaders().isEmpty()) {
                        sb.append(" (remove ").append(String.join(",", a.removeHeaders())).append(")");
                    }
                    parts.add(sb.toString());
                }
                if (attempts.size() > 2) {
                    parts.add("…");
                }
                result = String.join(" · ", parts);
            }
        }
        if (result.length() > 220) {
            result = result.substring(0, 217) + "…";
        }
        exampleCache.put(rule.id(), result);
        return result;
    }

    private boolean matchesQuery(String query, String... fields) {
        if (query == null || query.isEmpty()) {
            return true;
        }
        for (String field : fields) {
            if (field != null && field.toLowerCase(Locale.ROOT).contains(query)) {
                return true;
            }
        }
        return false;
    }

    private String esc(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
