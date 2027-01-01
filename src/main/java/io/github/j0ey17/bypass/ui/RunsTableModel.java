package io.github.j0ey17.bypass.ui;

import io.github.j0ey17.bypass.run.ScanRun;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/** Runs dashboard table: run metadata and summary counts. */
public final class RunsTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "#", "Name", "Status", "Started", "Requests", "Findings (P/I/E)", "Errors"
    };
    private final List<ScanRun> runs = new ArrayList<>();

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public int getRowCount() {
        return runs.size();
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        ScanRun run = runs.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> String.valueOf(run.id());
            case 1 -> run.name();
            case 2 -> run.status().label();
            case 3 -> formatStarted(run.startedAt());
            case 4 -> run.sentRequests() + (run.plannedRequests() > 0
                    ? " / " + run.plannedRequests() : "");
            case 5 -> run.findingsCount() + "/" + run.interestingCount() + "/" + run.exposureCount();
            case 6 -> String.valueOf(run.errorsCount());
            default -> "";
        };
    }

    private String formatStarted(String value) {
        if (value == null) {
            return "";
        }
        String s = value.replace("T", " ").replace("Z", "");
        return s.length() > 19 ? s.substring(0, 19) : s;
    }

    public void setRuns(List<ScanRun> newRuns) {
        runs.clear();
        if (newRuns != null) {
            runs.addAll(newRuns);
        }
        fireTableDataChanged();
    }

    public void updateRun(ScanRun run) {
        if (run == null) {
            return;
        }
        for (int i = 0; i < runs.size(); i++) {
            if (runs.get(i).id() == run.id()) {
                // Same mutable reference is typically already in the list; refresh row.
                fireTableRowsUpdated(i, i);
                return;
            }
        }
    }

    public Long runIdAt(int row) {
        if (row < 0 || row >= runs.size()) {
            return null;
        }
        return runs.get(row).id();
    }

    public int rowOf(long runId) {
        for (int i = 0; i < runs.size(); i++) {
            if (runs.get(i).id() == runId) {
                return i;
            }
        }
        return -1;
    }
}
