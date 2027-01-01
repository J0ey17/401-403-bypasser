package io.github.j0ey17.bypass.ui;

import io.github.j0ey17.bypass.core.CombinationMode;
import io.github.j0ey17.bypass.core.ScanConfig;
import io.github.j0ey17.bypass.core.ScanLevel;
import io.github.j0ey17.bypass.rules.RuleCatalog;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Settings panel: rate/safety, scan level and segment combination mode. */
public final class SettingsPanel extends JPanel
        implements burp.api.montoya.ui.settings.SettingsPanel {

    private final JTextField rateField = new JTextField("5", 8);
    private final JTextField delayField = new JTextField("0", 8);
    private final JTextField maxField = new JTextField("0", 8);

    private final JCheckBox scopeOnly = new JCheckBox("Only in-scope targets", true);
    private final JCheckBox safeMethods = new JCheckBox("Safe methods only (skip PUT/PATCH/DELETE/...)", true);
    private final JComboBox<ScanLevel> scanLevel = new JComboBox<>(ScanLevel.values());
    private final JTextArea scanLevelHint = hintArea();
    private final JComboBox<String> combinationMode = new JComboBox<>();
    private final JTextArea combinationHint = hintArea();

    private final JButton saveButton = new JButton("Save settings");
    private final JButton resetButton = new JButton("Reset defaults");
    private final List<javax.swing.JComponent> inputs = new ArrayList<>();
    private final Runnable onEdited;

    public SettingsPanel(Runnable onEdited) {
        this.onEdited = onEdited;
        setLayout(new BorderLayout());

        JPanel content = new JPanel();
        content.setLayout(new javax.swing.BoxLayout(content, javax.swing.BoxLayout.Y_AXIS));
        content.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel ratePanel = section("Rate limiting & safety");
        ratePanel.setLayout(new GridBagLayout());
        addFormRow(ratePanel, 0, "Rate (req/sec):", rateField);
        addFormRow(ratePanel, 1, "Delay (ms):", delayField);
        addFormRow(ratePanel, 2, "Max requests (0 = unlimited):", maxField);
        addFormRow(ratePanel, 3, "Scope:", scopeOnly);
        addFormRow(ratePanel, 4, "Verbs:", safeMethods);
        content.add(ratePanel);

        JPanel levelPanel = section("Scan level");
        levelPanel.setLayout(new GridBagLayout());
        addFormRow(levelPanel, 0, "Preset:", scanLevel);
        addHintRow(levelPanel, 1, scanLevelHint);
        scanLevel.addActionListener(e -> {
            updateHint();
            edited();
        });
        content.add(levelPanel);

        JPanel segmentPanel = section("Segment combination mode");
        segmentPanel.setLayout(new GridBagLayout());
        GridBagConstraints mc = new GridBagConstraints();
        mc.gridx = 0;
        mc.gridy = 0;
        mc.anchor = GridBagConstraints.WEST;
        mc.insets = new Insets(3, 3, 3, 3);
        JPanel modeRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        modeRow.add(new JLabel("Mode:"));
        for (CombinationMode mode : CombinationMode.values()) {
            combinationMode.addItem(mode.label());
        }
        combinationMode.setToolTipText("Single = one segment at a time; Pairwise = up to 2 segments; "
                + "Full = all combinations (requires a non-zero Max requests cap).");
        combinationMode.addActionListener(e -> {
            updateCombinationHint();
            edited();
        });
        modeRow.add(combinationMode);
        segmentPanel.add(modeRow, mc);
        addHintRow(segmentPanel, 1, combinationHint);
        content.add(segmentPanel);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        buttons.add(saveButton);
        buttons.add(resetButton);
        content.add(buttons);

        add(new JScrollPane(content), BorderLayout.CENTER);

        inputs.add(rateField);
        inputs.add(delayField);
        inputs.add(maxField);
        inputs.add(scopeOnly);
        inputs.add(safeMethods);
        inputs.add(scanLevel);
        inputs.add(combinationMode);
        inputs.add(saveButton);
        inputs.add(resetButton);

        DocumentListener documentListener = new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                edited();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                edited();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                edited();
            }
        };
        rateField.getDocument().addDocumentListener(documentListener);
        delayField.getDocument().addDocumentListener(documentListener);
        maxField.getDocument().addDocumentListener(documentListener);
        scopeOnly.addActionListener(e -> edited());
        safeMethods.addActionListener(e -> edited());
        updateHint();
        updateCombinationHint();
    }

    @Override
    public JComponent uiComponent() {
        return this;
    }

    @Override
    public Set<String> keywords() {
        return Set.of("401", "403", "bypass", "authorization", "scan level",
                "rate", "scope", "segment", "combination", "settings");
    }

    private JTextArea hintArea() {
        JTextArea area = new JTextArea(3, 70);
        area.setEditable(false);
        area.setFocusable(false);
        area.setOpaque(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        Font base = UIManager.getFont("Label.font");
        if (base != null) {
            area.setFont(base.deriveFont(base.getSize2D()));
        }
        return area;
    }

    private JPanel section(String title) {
        JPanel panel = new JPanel();
        panel.setBorder(BorderFactory.createTitledBorder(title));
        return panel;
    }

    private void addFormRow(JPanel panel, int row, String label, javax.swing.JComponent component) {
        GridBagConstraints lc = new GridBagConstraints();
        lc.gridx = 0;
        lc.gridy = row;
        lc.anchor = GridBagConstraints.WEST;
        lc.insets = new Insets(3, 3, 3, 10);
        panel.add(new JLabel(label), lc);

        GridBagConstraints fc = new GridBagConstraints();
        fc.gridx = 1;
        fc.gridy = row;
        fc.anchor = GridBagConstraints.WEST;
        fc.fill = GridBagConstraints.HORIZONTAL;
        fc.weightx = 1.0;
        fc.insets = new Insets(3, 3, 3, 3);
        panel.add(component, fc);
    }

    private void addHintRow(JPanel panel, int row, JTextArea area) {
        GridBagConstraints hc = new GridBagConstraints();
        hc.gridx = 0;
        hc.gridy = row;
        hc.gridwidth = 2;
        hc.weightx = 1.0;
        hc.fill = GridBagConstraints.HORIZONTAL;
        hc.anchor = GridBagConstraints.WEST;
        hc.insets = new Insets(2, 3, 4, 3);
        panel.add(area, hc);
    }

    private void updateHint() {
        ScanLevel selected = (ScanLevel) scanLevel.getSelectedItem();
        if (selected == null) {
            scanLevelHint.setText("");
            return;
        }
        RuleCatalog.Pack pack = RuleCatalog.bundled();
        long transforms = pack.segmentTransforms().stream().filter(t -> selected.includes(t.scanLevel())).count();
        long rules = pack.rules().stream().filter(r -> !"probe_list".equals(r.opType())
                && selected.includes(r.scanLevel())).count();
        scanLevelHint.setText(selected.description() + "\n"
                + transforms + " segment transforms · " + rules + " rules enabled at this level.");
    }

    private void updateCombinationHint() {
        int index = combinationMode.getSelectedIndex();
        String text;
        if (index <= 0) {
            text = "Single segment — exactly one segment is transformed per request.\n"
                    + "API: /api/v5/par1/par2  (segments: api | v5 | par1 | par2)\n"
                    + "Examples:\n"
                    + "  /API/v5/par1/par2\n"
                    + "  /api/V5/par1/par2\n"
                    + "  /api/v5/%70ar1/par2\n"
                    + "Request count grows linearly.";
        } else if (index == 1) {
            text = "Pairwise — singles plus every pair of segments transformed together.\n"
                    + "API: /api/v5/par1/par2\n"
                    + "Examples:\n"
                    + "  /API/V5/par1/par2\n"
                    + "  /API/v5/%70ar1/par2\n"
                    + "  /api/V5/par1/PAR2\n"
                    + "Request count grows quadratically.";
        } else {
            text = "Full combinations — every combination of transformed/unchanged segments "
                    + "(all-unchanged excluded).\n"
                    + "API: /api/v5/par1/par2\n"
                    + "Examples:\n"
                    + "  /API/V5/%70ar1/PAR2  (all segments)\n"
                    + "  all 1–3 segment variants too\n"
                    + "Requires a non-zero Max requests cap; generation is exponential.";
        }
        combinationHint.setText(text);
    }

    private void edited() {
        try {
            onEdited.run();
        } catch (Exception ignored) {
        }
    }

    public void load(ScanConfig config) {
        rateField.setText(String.valueOf(config.rate()));
        delayField.setText(String.valueOf(config.delayMs()));
        maxField.setText(String.valueOf(config.maxRequests()));
        scopeOnly.setSelected(config.scopeOnly());
        safeMethods.setSelected(config.safeMethods());
        scanLevel.setSelectedItem(config.scanLevel());
        combinationMode.setSelectedIndex(Math.max(0,
                java.util.Arrays.asList(CombinationMode.values()).indexOf(config.combinationMode())));
        updateHint();
        updateCombinationHint();
    }

    /** Reads and validates the fields; throws IllegalArgumentException with a user-facing message. */
    public ScanConfig readConfig() {
        double rate;
        int delay;
        int max;
        try {
            rate = Double.parseDouble(rateField.getText().trim().isEmpty() ? "0" : rateField.getText().trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("Rate must be a number.");
        }
        if (Double.isNaN(rate) || Double.isInfinite(rate)) {
            throw new IllegalArgumentException("Rate must be a finite number.");
        }
        try {
            delay = Integer.parseInt(delayField.getText().trim().isEmpty() ? "0" : delayField.getText().trim());
            max = Integer.parseInt(maxField.getText().trim().isEmpty() ? "0" : maxField.getText().trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("Delay and max requests must be integers.");
        }
        if (rate < 0 || delay < 0 || max < 0) {
            throw new IllegalArgumentException("Rate, delay, and max cannot be negative.");
        }
        int modeIndex = combinationMode.getSelectedIndex();
        CombinationMode mode = modeIndex >= 0 && modeIndex < CombinationMode.values().length
                ? CombinationMode.values()[modeIndex] : CombinationMode.SINGLE;
        ScanLevel level = scanLevel.getSelectedItem() instanceof ScanLevel selected ? selected : ScanLevel.BALANCED;
        return new ScanConfig(level, safeMethods.isSelected(), scopeOnly.isSelected(),
                mode, rate, delay, max);
    }

    public ScanConfig tryReadConfig() {
        try {
            return readConfig();
        } catch (Exception e) {
            return null;
        }
    }

    public JButton saveButton() {
        return saveButton;
    }

    public JButton resetButton() {
        return resetButton;
    }

    public void setInputsEnabled(boolean enabled) {
        for (javax.swing.JComponent component : inputs) {
            component.setEnabled(enabled);
        }
    }
}
