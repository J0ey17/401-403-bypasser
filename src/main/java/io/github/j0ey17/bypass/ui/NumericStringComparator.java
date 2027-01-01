package io.github.j0ey17.bypass.ui;

import java.util.Comparator;

/** Sorts numeric table cells such as row numbers numerically with a safe lexicographic fallback. */
public final class NumericStringComparator implements Comparator<Object> {

    @Override
    public int compare(Object left, Object right) {
        String a = left == null ? "" : String.valueOf(left).trim();
        String b = right == null ? "" : String.valueOf(right).trim();
        try {
            return Long.compare(Long.parseLong(a), Long.parseLong(b));
        } catch (Exception ignored) {
            return a.compareToIgnoreCase(b);
        }
    }
}
