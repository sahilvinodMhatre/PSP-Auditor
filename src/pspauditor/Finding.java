package pspauditor;

/**
 * Immutable data class representing a single security finding detected by a rule.
 * Findings are naturally ordered by severity (most severe first), then by file path,
 * then by line number.
 */
public class Finding implements Comparable<Finding> {

    private final String ruleId;
    private final String ruleName;
    private final String category;
    private final Severity severity;
    private final String filePath;
    private final int lineNumber;
    private final String lineContent;
    private final String description;
    private final String remediation;

    /**
     * Constructs a new Finding with all fields.
     *
     * @param ruleId      unique identifier of the rule that produced this finding
     * @param ruleName    human-readable name of the rule
     * @param category    category grouping (e.g. "Injection", "Credentials")
     * @param severity    severity level of the finding
     * @param filePath    path to the source file containing the issue
     * @param lineNumber  1-based line number where the issue was detected
     * @param lineContent the source line that triggered the finding
     * @param description explanation of the vulnerability
     * @param remediation guidance on how to fix the vulnerability
     */
    public Finding(String ruleId, String ruleName, String category, Severity severity,
                   String filePath, int lineNumber, String lineContent,
                   String description, String remediation) {
        this.ruleId = ruleId;
        this.ruleName = ruleName;
        this.category = category;
        this.severity = severity;
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.lineContent = lineContent;
        this.description = description;
        this.remediation = remediation;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getRuleName() {
        return ruleName;
    }

    public String getCategory() {
        return category;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getFilePath() {
        return filePath;
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public String getLineContent() {
        return lineContent;
    }

    public String getDescription() {
        return description;
    }

    public String getRemediation() {
        return remediation;
    }

    /**
     * Compares findings by severity order (ascending), then by file path
     * (lexicographic), then by line number (ascending).
     */
    public int compareTo(Finding other) {
        int cmp = this.severity.getOrder() - other.severity.getOrder();
        if (cmp != 0) {
            return cmp;
        }
        cmp = this.filePath.compareTo(other.filePath);
        if (cmp != 0) {
            return cmp;
        }
        return this.lineNumber - other.lineNumber;
    }

    public String toString() {
        return "[" + severity.getLabel() + "] " + ruleName
                + " (" + ruleId + ") at " + filePath + ":" + lineNumber;
    }
}
