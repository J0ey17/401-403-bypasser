package io.github.j0ey17.bypass.ui;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/** Queue table model: #, Method, URL. */
public final class QueueTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {"#", "Method", "URL"};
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

    public void setRows(List<String[]> data) {
        rows.clear();
        for (String[] row : data) {
            rows.add(new Object[]{row[0], row[1], row[2]});
        }
        fireTableDataChanged();
    }
}
