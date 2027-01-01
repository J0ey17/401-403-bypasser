package io.github.j0ey17.bypass.ui;

import io.github.j0ey17.bypass.rules.CreditsCatalog;

import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;
import java.util.Locale;

/** Complete, searchable attribution list rendered as a clean HTML catalogue. */
public final class CreditsPanel extends JPanel {

    private final JTextField searchField = new JTextField(24);
    private final JEditorPane viewer = new JEditorPane();

    public CreditsPanel() {
        super(new BorderLayout());
        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        filterBar.add(new JLabel("Search credits:"));
        filterBar.add(searchField);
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
        add(filterBar, BorderLayout.NORTH);
        add(new JScrollPane(viewer), BorderLayout.CENTER);
        refresh();
    }

    private void refresh() {
        CreditsCatalog.Credits credits = CreditsCatalog.bundled();
        String query = searchField.getText().trim().toLowerCase(Locale.ROOT);
        StringBuilder html = new StringBuilder();
        html.append("<html><head><style>")
                .append("body{font-family:sans-serif;padding:10px;} ")
                .append("h2{margin-bottom:2px;} h3{margin-top:18px;border-bottom:1px solid #999;padding-bottom:2px;} ")
                .append("table{border-collapse:collapse;width:100%;} td,th{border:1px solid #bbb;padding:2px 5px;vertical-align:top;font-size:11px;} ")
                .append("th{text-align:left;} .url{color:#336699;}</style></head><body>");
        html.append("<h2>401/403 Bypass Extension — Credits &amp; Sources</h2>");
        html.append("<p><b>Version:</b> ").append(esc(io.github.j0ey17.bypass.Bypass403Extension.VERSION))
                .append(" · <b>Sources listed:</b> ").append(credits.entryCount())
                .append(" · <b>License:</b> MIT License — Shantanu Saxena</p>");
        int shown = 0;
        for (CreditsCatalog.Section section : credits.sections()) {
            List<CreditsCatalog.Entry> entries = section.entries().stream()
                    .filter(e -> matches(query, e)).toList();
            if (entries.isEmpty()) {
                continue;
            }
            shown += entries.size();
            html.append("<h3>").append(esc(section.title())).append("</h3>");
            html.append("<table><tr><th>Name / contribution</th><th>Author / org</th><th>URL</th><th>License</th></tr>");
            for (CreditsCatalog.Entry entry : entries) {
                html.append("<tr><td><b>").append(esc(entry.name())).append("</b>");
                if (!entry.contribution().isEmpty()) {
                    html.append("<br><i>").append(esc(entry.contribution())).append("</i>");
                }
                html.append("</td><td>").append(esc(entry.author())).append("</td><td class=\"url\">")
                        .append(esc(entry.url())).append("</td><td>").append(esc(entry.license()))
                        .append("</td></tr>");
            }
            html.append("</table>");
        }
        if (shown == 0) {
            html.append("<p>No matching credits.</p>");
        }
        html.append("</body></html>");
        viewer.setText(html.toString());
        viewer.setCaretPosition(0);
    }

    private boolean matches(String query, CreditsCatalog.Entry entry) {
        if (query == null || query.isEmpty()) {
            return true;
        }
        for (String field : new String[]{entry.name(), entry.author(), entry.contribution(), entry.url(),
                entry.license(), entry.sourceId()}) {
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
