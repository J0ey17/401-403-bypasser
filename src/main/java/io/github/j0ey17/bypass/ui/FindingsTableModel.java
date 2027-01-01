package io.github.j0ey17.bypass.ui;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/** Findings table model: #, Variant Request, Baseline, Variant, Finding, Why. */
public final class FindingsTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "#", "Variant Request", "Baseline Response", "Variant Response", "Finding", "Why"
    };
    private final List<Object[]> rows = new ArrayList<>();

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        return rows.get(rowIndex)[columnIndex];
    }

    public void addRow(Object[] row) {
        rows.add(row);
        int index = rows.size() - 1;
        fireTableRowsInserted(index, index);
    }

    public void clear() {
        int size = rows.size();
        rows.clear();
        if (size > 0) {
            fireTableRowsDeleted(0, size - 1);
        }
    }
}
