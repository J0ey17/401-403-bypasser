package io.github.j0ey17.bypass.ui;

import io.github.j0ey17.bypass.run.ScanRun;

import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;
import java.util.function.LongConsumer;

/** Runs dashboard table with rename/delete/clear actions. */
public final class RunsPanel extends JPanel {

    private final RunsTableModel model = new RunsTableModel();
    private final JTable table = new JTable(model);
    private final JButton renameButton = new JButton("Rename");
    private final JButton deleteButton = new JButton("Delete Run");
    private final JButton clearAllButton = new JButton("Clear All Runs");
    private final LongConsumer onSelect;
    private boolean updatingSelection;
    private boolean actionsEnabled = true;

    public RunsPanel(Runnable onRename, Runnable onDelete, Runnable onClearAll, LongConsumer onSelect) {
        super(new BorderLayout());
        this.onSelect = onSelect;
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);
        table.setAutoCreateRowSorter(false);
        table.getColumnModel().getColumn(0).setPreferredWidth(36);
        table.getColumnModel().getColumn(1).setPreferredWidth(220);
        table.getColumnModel().getColumn(2).setPreferredWidth(85);
        table.getColumnModel().getColumn(3).setPreferredWidth(145);
        table.getColumnModel().getColumn(4).setPreferredWidth(85);
        table.getColumnModel().getColumn(5).setPreferredWidth(120);
        table.getColumnModel().getColumn(6).setPreferredWidth(55);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && !updatingSelection) {
                Long id = selectedRunId();
                if (id != null && onSelect != null) {
                    onSelect.accept(id);
                }
            }
        });

        renameButton.addActionListener(e -> {
            if (onRename != null) {
                onRename.run();
            }
        });
        deleteButton.addActionListener(e -> {
            if (onDelete != null) {
                onDelete.run();
            }
        });
        clearAllButton.addActionListener(e -> {
            if (onClearAll != null) {
                onClearAll.run();
            }
        });
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        toolbar.add(renameButton);
        toolbar.add(deleteButton);
        toolbar.add(clearAllButton);

        add(toolbar, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
        updateActionButtons();
    }

    public void setRuns(List<ScanRun> runs, Long selectedId) {
        updatingSelection = true;
        try {
            model.setRuns(runs);
            int row = selectedId == null ? -1 : model.rowOf(selectedId);
            if (row >= 0) {
                table.getSelectionModel().setSelectionInterval(row, row);
            } else {
                table.clearSelection();
            }
        } finally {
            updatingSelection = false;
        }
        updateActionButtons();
    }

    public void updateRun(ScanRun run) {
        model.updateRun(run);
        updateActionButtons();
    }

    public Long selectedRunId() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        return model.runIdAt(table.convertRowIndexToModel(viewRow));
    }

    public void selectRun(long runId) {
        updatingSelection = true;
        try {
            int row = model.rowOf(runId);
            if (row >= 0) {
                table.getSelectionModel().setSelectionInterval(row, row);
            }
        } finally {
            updatingSelection = false;
        }
    }

    public void setActionsEnabled(boolean enabled) {
        this.actionsEnabled = enabled;
        updateActionButtons();
    }

    private void updateActionButtons() {
        boolean hasSelection = table.getSelectedRow() >= 0;
        boolean hasRuns = model.getRowCount() > 0;
        renameButton.setEnabled(actionsEnabled && hasSelection);
        deleteButton.setEnabled(actionsEnabled && hasSelection);
        clearAllButton.setEnabled(actionsEnabled && hasRuns);
    }

    public JTable getTable() {
        return table;
    }
}
