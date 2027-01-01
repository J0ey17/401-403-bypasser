package io.github.j0ey17.bypass.ui;

import io.github.j0ey17.bypass.core.Classifier;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.model.RetainedMessage;
import io.github.j0ey17.bypass.run.ScanRun;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.util.Locale;
import java.util.Set;
import java.util.function.IntFunction;

/** Findings table, filters, empty-state notice and Findings-only viewer. */
public final class FindingsPanel extends JPanel {

    private static final Set<String> FINDING_VALUES = Set.of("POSSIBLE_BYPASS", "INTERESTING", "EXPOSURE");

    private final FindingsTableModel model = new FindingsTableModel();
    private final JTable table = new JTable(model);
    private final TableRowSorter<FindingsTableModel> sorter = new TableRowSorter<>(model);
    private final JTextField filterField = new JTextField(20);
    private final JComboBox<String> statusFilter = new JComboBox<>(new String[]{
            "All Statuses", "Hide 401/403", "2xx (Success)",
            "3xx (Redirect)", "4xx (Client Err)", "5xx (Server Err)", "N/A (No Resp)"
    });
    private final JCheckBox onlyFindings = new JCheckBox("Show findings only", false);
    private final JLabel countsLabel = new JLabel("0 findings / 0 rows");
    private final JLabel noticeLabel = new JLabel("");
    private final MessageViewerPanel viewer;
    private final IntFunction<ResultRecord> recordLookup;
    private final IntFunction<RetainedMessage> retainedLookup;
    private final IntFunction<Integer> baselineRowLookup;
    private final Runnable onCountChanged;
    private final JSplitPane split;
    private int requestedDividerLocation;
    private boolean dividerApplied;

    public FindingsPanel(MessageViewerPanel viewer,
                         IntFunction<ResultRecord> recordLookup,
                         IntFunction<RetainedMessage> retainedLookup,
                         IntFunction<Integer> baselineRowLookup,
                         Runnable onCountChanged) {
        super(new BorderLayout());
        this.viewer = viewer;
        this.recordLookup = recordLookup;
        this.retainedLookup = retainedLookup;
        this.baselineRowLookup = baselineRowLookup;
        this.onCountChanged = onCountChanged;

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        filterBar.add(new JLabel("Search:"));
        filterBar.add(filterField);
        filterBar.add(new JLabel("Status:"));
        filterBar.add(statusFilter);
        onlyFindings.setToolTipText("Hides baselines and non-flagged rows. Unchecked by default so all attempts are visible.");
        filterBar.add(onlyFindings);
        JButton reset = new JButton("Reset");
        reset.addActionListener(e -> resetFilters());
        filterBar.add(reset);
        filterBar.add(countsLabel);

        JPanel topRow = new JPanel(new BorderLayout());
        topRow.add(filterBar, BorderLayout.CENTER);
        noticeLabel.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
        noticeLabel.setVisible(false);
        JPanel top = new JPanel(new BorderLayout());
        top.add(topRow, BorderLayout.NORTH);
        top.add(noticeLabel, BorderLayout.SOUTH);

        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);
        sorter.setComparator(0, new NumericStringComparator());
        sorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends FindingsTableModel, ? extends Integer> entry) {
                return includeRow(entry);
            }
        });
        int[] widths = {34, 380, 140, 140, 95, 220};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        table.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting()) {
                onSelectionChanged();
            }
        });

        split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table), viewer);
        split.setResizeWeight(0.62);
        split.setOneTouchExpandable(true);
        split.setContinuousLayout(true);
        split.addComponentListener(new ComponentAdapter() {
            @Override
            public void componentResized(ComponentEvent e) {
                applyDividerIfPossible();
            }
        });

        filterField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                applyFilters();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                applyFilters();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                applyFilters();
            }
        });
        statusFilter.addActionListener(e -> applyFilters());
        onlyFindings.addActionListener(e -> applyFilters());

        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        updateCounts();
    }

    private boolean includeRow(RowFilter.Entry<? extends FindingsTableModel, ? extends Integer> entry) {
        try {
            FindingsTableModel entryModel = entry.getModel();
            int row = entry.getIdentifier();
            String rowNumber = String.valueOf(entryModel.getValueAt(row, 0));
            String variantRequest = String.valueOf(entryModel.getValueAt(row, 1));
            String baselineResponse = String.valueOf(entryModel.getValueAt(row, 2));
            String variantResponse = String.valueOf(entryModel.getValueAt(row, 3));
            String possible = String.valueOf(entryModel.getValueAt(row, 4));
            String why = String.valueOf(entryModel.getValueAt(row, 5));
            String status = variantResponse.split("\\|", 2)[0].trim();

            if (onlyFindings.isSelected() && !FINDING_VALUES.contains(possible)) {
                return false;
            }
            Object selected = statusFilter.getSelectedItem();
            String statusFilterValue = selected == null ? "All Statuses" : String.valueOf(selected);
            switch (statusFilterValue) {
                case "2xx (Success)" -> {
                    if (!status.startsWith("2")) {
                        return false;
                    }
                }
                case "3xx (Redirect)" -> {
                    if (!status.startsWith("3")) {
                        return false;
                    }
                }
                case "4xx (Client Err)" -> {
                    if (!status.startsWith("4")) {
                        return false;
                    }
                }
                case "5xx (Server Err)" -> {
                    if (!status.startsWith("5")) {
                        return false;
                    }
                }
                case "Hide 401/403" -> {
                    if (status.equals("401") || status.equals("403")) {
                        return false;
                    }
                }
                case "N/A (No Resp)" -> {
                    if (!status.equals("N/A")) {
                        return false;
                    }
                }
                default -> {
                }
            }
            String query = filterField.getText().trim().toLowerCase(Locale.ROOT);
            if (!query.isEmpty()) {
                String haystack = (rowNumber + " " + variantRequest + " " + baselineResponse + " "
                        + variantResponse + " " + possible + " " + why).toLowerCase(Locale.ROOT);
                if (!haystack.contains(query)) {
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            return true;
        }
    }

    private void resetFilters() {
        filterField.setText("");
        statusFilter.setSelectedIndex(0);
        onlyFindings.setSelected(false);
        applyFilters();
    }

    private void applyFilters() {
        try {
            sorter.sort();
            updateCounts();
            if (onCountChanged != null) {
                onCountChanged.run();
            }
        } catch (Exception ignored) {
        }
    }

    public void addRow(int rowNumber, String variantRequest, String baselineResponse,
                       String variantResponse, String finding, String why) {
        model.addRow(new Object[]{
                String.valueOf(rowNumber), variantRequest, baselineResponse,
                variantResponse, finding, why == null ? "" : why
        });
        updateCounts();
        if (onCountChanged != null) {
            onCountChanged.run();
        }
    }

    public void clear() {
        model.clear();
        viewer.clear();
        updateCounts();
        if (onCountChanged != null) {
            onCountChanged.run();
        }
    }

    /** Loads all rows for a dashboard run (live or restored from project persistence). */
    public void loadRun(ScanRun run) {
        model.clear();
        viewer.clear();
        if (run != null) {
            int count = run.rowCount();
            for (int i = 1; i <= count; i++) {
                Object[] row = buildRow(run, i);
                if (row != null) {
                    model.addRow(row);
                }
            }
        }
        applyFilters();
        viewer.clear();
    }

    private Object[] buildRow(ScanRun run, int rowNumber) {
        ResultRecord rec = run.resultForRow(rowNumber);
        if (rec == null) {
            return null;
        }
        String group = rec.group();
        boolean isBaselineRow = "baseline".equals(group) || "framework-baseline".equals(group);
        Integer status = rec.status() != null && rec.status() > 0 ? rec.status() : null;
        String variantCell = Classifier.responseCell(status, rec.responseBodyLen(), rec.location());
        String baselineCell;
        if (isBaselineRow) {
            baselineCell = variantCell;
            variantCell = "N/A";
        } else if ("framework".equals(group)) {
            baselineCell = "N/A";
        } else {
            Integer baseRow = run.baselineRowFor(rowNumber);
            ResultRecord base = baseRow == null ? null : run.resultForRow(baseRow);
            if (base == null) {
                baselineCell = "N/A";
            } else {
                Integer baseStatus = base.status() != null && base.status() > 0 ? base.status() : null;
                baselineCell = Classifier.responseCell(baseStatus, base.responseBodyLen(), base.location());
            }
        }
        String variantRequest = rec.method() + " | " + rec.url();
        return new Object[]{
                String.valueOf(rowNumber), variantRequest, baselineCell, variantCell,
                rec.finding(), rec.summary()
        };
    }

    private void onSelectionChanged() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            viewer.clear();
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        Object rowValue = table.getModel().getValueAt(modelRow, 0);
        try {
            int rowNumber = Integer.parseInt(String.valueOf(rowValue));
            ResultRecord record = recordLookup == null ? null : recordLookup.apply(rowNumber);
            RetainedMessage retained = retainedLookup == null ? null : retainedLookup.apply(rowNumber);
            Integer baselineRow = baselineRowLookup == null ? null : baselineRowLookup.apply(rowNumber);
            boolean baselineLinked = baselineRow != null && baselineRow > 0 && baselineRow != rowNumber;
            RetainedMessage baselineRetained = baselineLinked && retainedLookup != null
                    ? retainedLookup.apply(baselineRow) : null;
            viewer.showRow(record, retained, baselineRetained, baselineLinked);
        } catch (Exception e) {
            viewer.clear();
        }
    }

    private void updateCounts() {
        int total = model.getRowCount();
        int findings = 0;
        for (int i = 0; i < total; i++) {
            if (FINDING_VALUES.contains(String.valueOf(model.getValueAt(i, 4)))) {
                findings++;
            }
        }
        int visible = table.getRowCount();
        String text = findings + " finding" + (findings == 1 ? "" : "s") + " / " + total + " row"
                + (total == 1 ? "" : "s");
        if (visible != total) {
            text += " (" + visible + " shown)";
        }
        countsLabel.setText(text);

        if (total > 0 && visible == 0) {
            noticeLabel.setText("Rows are hidden by current filters — click Reset or uncheck Show findings only.");
            noticeLabel.setVisible(true);
        } else {
            noticeLabel.setText("");
            noticeLabel.setVisible(false);
        }
    }

    public JTable getTable() {
        return table;
    }

    public int visibleCount() {
        return table.getRowCount();
    }

    public int totalCount() {
        return model.getRowCount();
    }

    public int findingCount() {
        int findings = 0;
        for (int i = 0; i < model.getRowCount(); i++) {
            if (FINDING_VALUES.contains(String.valueOf(model.getValueAt(i, 4)))) {
                findings++;
            }
        }
        return findings;
    }

    public int viewerDivider() {
        return split.getDividerLocation();
    }

    public void setViewerDivider(int location) {
        requestedDividerLocation = location;
        applyDividerIfPossible();
    }

    private void applyDividerIfPossible() {
        int height = split.getHeight();
        if (height <= 0) {
            return;
        }
        int dividerSize = split.getDividerSize();
        int maxTop = height - dividerSize - 120;
        if (maxTop < 80) {
            return;
        }
        int defaultTop = (int) Math.round(height * 0.62);
        int target = requestedDividerLocation > 0 ? requestedDividerLocation : defaultTop;
        target = Math.max(80, Math.min(target, maxTop));
        if (!dividerApplied) {
            split.setDividerLocation(target);
            dividerApplied = true;
        } else if (split.getDividerLocation() <= 0
                || split.getDividerLocation() >= height - dividerSize - 20) {
            split.setDividerLocation(target);
        }
    }
}
