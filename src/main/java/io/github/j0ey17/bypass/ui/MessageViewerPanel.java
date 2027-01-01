package io.github.j0ey17.bypass.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.model.RetainedMessage;

import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;

/**
 * Classification detail + Burp-native request/response editors with an optional
 * Autorize-style baseline-vs-variant comparison. HTTP content is rendered only
 * by Montoya's HttpRequestEditor / HttpResponseEditor components.
 */
public final class MessageViewerPanel extends JPanel {

    private final MontoyaApi api;
    private final HttpRequestEditor variantRequestEditor;
    private final HttpResponseEditor variantResponseEditor;
    private final HttpRequestEditor baselineRequestEditor;
    private final HttpResponseEditor baselineResponseEditor;
    private final JTabbedPane variantTabs = new JTabbedPane();
    private final JTabbedPane baselineTabs = new JTabbedPane();
    private final JPanel displayPanel = new JPanel(new BorderLayout());
    private final JPanel comparePanel = new JPanel(new GridLayout(1, 2, 4, 0));
    private final JPanel variantColumn = new JPanel(new BorderLayout());
    private final JPanel baselineColumn = new JPanel(new BorderLayout());
    private final JLabel statusLabel = new JLabel("");
    private final JTextArea detailArea = new JTextArea(4, 40);
    private final JCheckBox compareBox = new JCheckBox("Compare with baseline");

    private boolean compareRequested;
    private ResultRecord currentRecord;
    private RetainedMessage currentRetained;
    private RetainedMessage currentBaselineRetained;

    public MessageViewerPanel(MontoyaApi api) {
        super(new BorderLayout());
        this.api = api;
        this.variantRequestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        this.variantResponseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        this.baselineRequestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        this.baselineResponseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        try {
            Font displayFont = api.userInterface().currentDisplayFont();
            if (displayFont != null) {
                detailArea.setFont(displayFont);
            }
        } catch (Exception ignored) {
        }
        JScrollPane detailScroll = new JScrollPane(detailArea);
        detailScroll.setBorder(BorderFactory.createTitledBorder("Classification & evidence"));
        detailScroll.setPreferredSize(new Dimension(600, 92));

        compareBox.setToolTipText("Show baseline request/response together with the selected variant");
        compareBox.setEnabled(false);
        compareBox.addActionListener(e -> {
            compareRequested = compareBox.isSelected();
            updateLayout();
        });
        JPanel compareBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        statusLabel.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
        compareBar.add(statusLabel);
        compareBar.add(compareBox);
        JPanel detailPanel = new JPanel(new BorderLayout());
        detailPanel.add(detailScroll, BorderLayout.CENTER);
        detailPanel.add(compareBar, BorderLayout.SOUTH);

        variantTabs.addTab("Request", variantRequestEditor.uiComponent());
        variantTabs.addTab("Response", variantResponseEditor.uiComponent());
        baselineTabs.addTab("Request", baselineRequestEditor.uiComponent());
        baselineTabs.addTab("Response", baselineResponseEditor.uiComponent());

        variantColumn.add(new JLabel(" Variant"), BorderLayout.NORTH);
        variantColumn.add(variantTabs, BorderLayout.CENTER);
        baselineColumn.add(new JLabel(" Baseline"), BorderLayout.NORTH);
        baselineColumn.add(baselineTabs, BorderLayout.CENTER);
        displayPanel.add(variantColumn, BorderLayout.CENTER);
        displayPanel.setMinimumSize(new Dimension(200, 120));

        add(detailPanel, BorderLayout.NORTH);
        add(displayPanel, BorderLayout.CENTER);
        try {
            api.userInterface().applyThemeToComponent(this);
        } catch (Exception ignored) {
        }
        clear();
    }

    public void clear() {
        currentRecord = null;
        currentRetained = null;
        currentBaselineRetained = null;
        detailArea.setText("Select a row to inspect its classification reason, evidence and retained request/response.");
        detailArea.setCaretPosition(0);
        statusLabel.setText("");
        compareBox.setEnabled(false);
        compareBox.setSelected(false);
        clearEditors();
        displayPanel.removeAll();
        comparePanel.removeAll();
        displayPanel.add(variantColumn, BorderLayout.CENTER);
        displayPanel.revalidate();
        displayPanel.repaint();
    }

    public void showRow(ResultRecord record, RetainedMessage retained,
                        RetainedMessage baselineRetained, boolean baselineLinked) {
        currentRecord = record;
        currentRetained = retained;
        currentBaselineRetained = baselineRetained;
        if (record == null) {
            clear();
            return;
        }
        updateDetail(record, retained);

        boolean canCompare = retained != null && baselineRetained != null && baselineLinked;
        compareBox.setEnabled(canCompare);
        if (!canCompare) {
            compareBox.setToolTipText(baselineLinked
                    ? "Baseline message is not retained for this row"
                    : "This row is a baseline or has no linked baseline");
        } else {
            compareBox.setToolTipText("Show baseline request/response together with the selected variant");
        }
        compareBox.setSelected(canCompare && compareRequested);

        if (retained == null) {
            clearRequest(variantRequestEditor);
            clearResponse(variantResponseEditor);
            clearRequest(baselineRequestEditor);
            clearResponse(baselineResponseEditor);
            statusLabel.setText("No retained message data for this row.");
        } else {
            statusLabel.setText("");
            populateRetained(variantRequestEditor, variantResponseEditor, retained, record.url());
            if (baselineRetained != null) {
                populateRetained(baselineRequestEditor, baselineResponseEditor, baselineRetained, record.url());
            } else {
                clearRequest(baselineRequestEditor);
                clearResponse(baselineResponseEditor);
            }
        }
        updateLayout();
    }

    private void updateLayout() {
        displayPanel.removeAll();
        comparePanel.removeAll();
        if (currentRetained != null && compareBox.isSelected() && currentBaselineRetained != null) {
            comparePanel.add(baselineColumn);
            comparePanel.add(variantColumn);
            displayPanel.add(comparePanel, BorderLayout.CENTER);
        } else {
            displayPanel.add(variantColumn, BorderLayout.CENTER);
        }
        displayPanel.revalidate();
        displayPanel.repaint();
    }

    private void updateDetail(ResultRecord record, RetainedMessage retained) {
        String finding = record.finding().isEmpty() ? "NOT FLAGGED" : record.finding();
        StringBuilder text = new StringBuilder();
        text.append("Finding: ").append(finding).append("\n");
        text.append("Rule: ").append(record.group()).append(" / ").append(record.rule()).append("\n");
        if (!record.summary().isEmpty()) {
            text.append("Classification: ").append(record.summary()).append("\n");
        }
        if (!record.reason().isEmpty()) {
            text.append("Why: ").append(record.reason()).append("\n");
        }
        if (!record.evidence().isEmpty()) {
            text.append("Evidence: ").append(record.evidence()).append("\n");
        }
        // Full request/response messages are retained for every row.
        detailArea.setText(text.toString());
        detailArea.setCaretPosition(0);
    }

    private void populateRetained(HttpRequestEditor requestEditor, HttpResponseEditor responseEditor,
                                  RetainedMessage retained, String url) {
        populateRequest(requestEditor, retained.service(), retained.requestBytes(), url);
        populateResponse(responseEditor, retained.responseBytes());
    }

    private void populateRequest(HttpRequestEditor editor, HttpService service,
                                 byte[] requestBytes, String url) {
        try {
            HttpRequest request;
            if (requestBytes == null || requestBytes.length == 0) {
                request = HttpRequest.httpRequest();
            } else {
                HttpService resolved = service;
                if (resolved == null && url != null && !url.isEmpty()) {
                    try {
                        resolved = HttpRequest.httpRequestFromUrl(url).httpService();
                    } catch (Exception ignored) {
                    }
                }
                request = resolved != null
                        ? HttpRequest.httpRequest(resolved, ByteArray.byteArray(requestBytes))
                        : HttpRequest.httpRequest(ByteArray.byteArray(requestBytes));
            }
            editor.setRequest(request);
        } catch (Exception e) {
            api.logging().logToError("Failed to display retained request", e);
            statusLabel.setText("Request viewer error — see Burp Errors.");
            clearRequest(editor);
        } finally {
            try {
                editor.uiComponent().revalidate();
                editor.uiComponent().repaint();
            } catch (Exception ignored) {
            }
        }
    }

    private void populateResponse(HttpResponseEditor editor, byte[] responseBytes) {
        try {
            HttpResponse response = responseBytes == null || responseBytes.length == 0
                    ? HttpResponse.httpResponse()
                    : HttpResponse.httpResponse(ByteArray.byteArray(responseBytes));
            editor.setResponse(response);
        } catch (Exception e) {
            api.logging().logToError("Failed to display retained response", e);
            statusLabel.setText("Response viewer error — see Burp Errors.");
            clearResponse(editor);
        } finally {
            try {
                editor.uiComponent().revalidate();
                editor.uiComponent().repaint();
            } catch (Exception ignored) {
            }
        }
    }

    private void clearRequest(HttpRequestEditor editor) {
        try {
            editor.setRequest(HttpRequest.httpRequest());
        } catch (Exception ignored) {
        }
    }

    private void clearResponse(HttpResponseEditor editor) {
        try {
            editor.setResponse(HttpResponse.httpResponse());
        } catch (Exception ignored) {
        }
    }

    private void clearEditors() {
        clearRequest(variantRequestEditor);
        clearResponse(variantResponseEditor);
        clearRequest(baselineRequestEditor);
        clearResponse(baselineResponseEditor);
    }
}
