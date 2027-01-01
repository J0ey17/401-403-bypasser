package io.github.j0ey17.bypass.core;

/** How many path segments are transformed together by the segment engine. */
public enum CombinationMode {
    SINGLE("single", "Single segment"),
    PAIRWISE("pairwise", "Pairwise (up to 2 segments)"),
    FULL("full", "Full combinations (all segments, requires max cap)");

    private final String id;
    private final String label;

    CombinationMode(String id, String label) {
        this.id = id;
        this.label = label;
    }

    public String id() {
        return id;
    }

    public String label() {
        return label;
    }

    public static CombinationMode fromId(String value) {
        if (value != null) {
            for (CombinationMode mode : values()) {
                if (mode.id.equalsIgnoreCase(value.trim())) {
                    return mode;
                }
            }
        }
        return SINGLE;
    }

    @Override
    public String toString() {
        return label;
    }
}
