package io.github.j0ey17.bypass.ui;

import io.github.j0ey17.bypass.model.RequestTemplate;

import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JToggleButton;
import javax.swing.ListSelectionModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/** Queued request templates table with its own local toolbar. */
public final class QueuePanel extends JPanel {

    private final QueueTableModel model = new QueueTableModel();
    private final JTable table = new JTable(model);
    private final JButton removeButton = new JButton("Remove Selected");
    private final JButton clearButton = new JButton("Clear Queue");
    private final JToggleButton dedupeToggle =
            new JToggleButton("Dedupe new pushes (Method + URL)", false);
    private boolean actionsEnabled = true;

    public QueuePanel(Runnable onRemoveSelected, Runnable onClearQueue,
                      Consumer<Boolean> onDedupeChanged) {
        super(new BorderLayout());
        TableRowSorter<QueueTableModel> sorter = new TableRowSorter<>(model);
        sorter.setComparator(0, new NumericStringComparator());
        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setFillsViewportHeight(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(36);
        table.getColumnModel().getColumn(1).setPreferredWidth(70);
        table.getColumnModel().getColumn(2).setPreferredWidth(620);
        table.getSelectionModel().addListSelectionListener(e -> updateActionButtons());

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        removeButton.addActionListener(e -> {
            if (onRemoveSelected != null) {
                onRemoveSelected.run();
            }
        });
        clearButton.addActionListener(e -> {
            if (onClearQueue != null) {
                onClearQueue.run();
            }
        });
        dedupeToggle.setToolTipText("<html>When enabled, new pushes are skipped when another queued request "
                + "has the same HTTP method and URL (headers, body and cookies ignored). "
                + "Off by default; existing queue entries are not removed.</html>");
        dedupeToggle.addActionListener(e -> {
            if (onDedupeChanged != null) {
                onDedupeChanged.accept(dedupeToggle.isSelected());
            }
        });
        toolbar.add(removeButton);
        toolbar.add(clearButton);
        toolbar.add(dedupeToggle);

        add(toolbar, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
        updateActionButtons();
    }

    public void setTemplates(List<RequestTemplate> templates) {
        List<String[]> rows = new ArrayList<>();
        for (int i = 0; i < templates.size(); i++) {
            RequestTemplate template = templates.get(i);
            rows.add(new String[]{String.valueOf(i + 1), template.method(), template.url()});
        }
        model.setRows(rows);
        updateActionButtons();
    }

    public List<Integer> selectedModelRows() {
        List<Integer> result = new ArrayList<>();
        for (int viewRow : table.getSelectedRows()) {
            result.add(table.convertRowIndexToModel(viewRow));
        }
        return result;
    }

    public void clearSelection() {
        table.clearSelection();
    }

    public void setActionsEnabled(boolean enabled) {
        this.actionsEnabled = enabled;
        updateActionButtons();
    }

    private void updateActionButtons() {
        clearButton.setEnabled(actionsEnabled && model.getRowCount() > 0);
        removeButton.setEnabled(actionsEnabled && table.getSelectedRowCount() > 0);
        dedupeToggle.setEnabled(actionsEnabled);
    }

    public JTable getTable() {
        return table;
    }
}
