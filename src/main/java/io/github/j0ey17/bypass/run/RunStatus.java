package io.github.j0ey17.bypass.run;

/** Lifecycle state of a dashboard scan run. */
public enum RunStatus {
    RUNNING("Running"),
    COMPLETED("Completed"),
    STOPPED("Stopped"),
    FAILED("Failed"),
    INTERRUPTED("Interrupted");

    private final String label;

    RunStatus(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    public static RunStatus fromName(String value) {
        if (value != null) {
            for (RunStatus status : values()) {
                if (status.name().equalsIgnoreCase(value.trim())) {
                    return status;
                }
            }
        }
        return INTERRUPTED;
    }
}
