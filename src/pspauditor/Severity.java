package pspauditor;

/**
 * Severity levels for security findings, ordered from most to least severe.
 * Each severity carries a human-readable label and a numeric sort order.
 */
public enum Severity {

    CRITICAL("Critical", 1),
    HIGH("High", 2),
    MEDIUM("Medium", 3),
    LOW("Low", 4),
    INFO("Info", 5);

    private final String label;
    private final int order;

    Severity(String label, int order) {
        this.label = label;
        this.order = order;
    }

    /**
     * Returns the human-readable label for this severity (e.g. "Critical").
     */
    public String getLabel() {
        return label;
    }

    /**
     * Returns the numeric sort order (1 = most severe).
     */
    public int getOrder() {
        return order;
    }

    /**
     * Resolves a Severity from its label string (case-insensitive).
     *
     * @param text the label to look up, e.g. "high" or "HIGH"
     * @return the matching Severity
     * @throws IllegalArgumentException if no match is found
     */
    public static Severity fromString(String text) {
        if (text != null) {
            for (Severity s : Severity.values()) {
                if (s.label.equalsIgnoreCase(text)) {
                    return s;
                }
            }
        }
        throw new IllegalArgumentException("No Severity with label: " + text);
    }
}
