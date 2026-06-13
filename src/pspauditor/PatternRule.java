package pspauditor;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A simple vulnerability rule driven by a single regular-expression pattern.
 * Each source line is tested against the pattern; matches produce findings.
 */
public class PatternRule extends VulnerabilityRule {

    private final String id;
    private final String name;
    private final String category;
    private final Severity severity;
    private final String description;
    private final String remediation;
    private final Pattern pattern;

    /**
     * @param id              unique rule identifier
     * @param name            human-readable rule name
     * @param category        category grouping
     * @param severity        severity level
     * @param description     explanation of the vulnerability
     * @param remediation     fix guidance
     * @param regexPattern    regular expression to match against each line
     * @param caseInsensitive whether to compile the pattern case-insensitively
     */
    public PatternRule(String id, String name, String category, Severity severity,
                       String description, String remediation,
                       String regexPattern, boolean caseInsensitive) {
        this.id = id;
        this.name = name;
        this.category = category;
        this.severity = severity;
        this.description = description;
        this.remediation = remediation;
        int flags = caseInsensitive ? Pattern.CASE_INSENSITIVE : 0;
        this.pattern = Pattern.compile(regexPattern, flags);
    }

    public String getId() { return id; }
    public String getName() { return name; }
    public String getCategory() { return category; }
    public Severity getSeverity() { return severity; }
    public String getDescription() { return description; }
    public String getRemediation() { return remediation; }

    public List<Finding> scan(String filePath, List<String> lines) {
        List<Finding> findings = new ArrayList<Finding>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            Matcher m = pattern.matcher(line);
            if (m.find()) {
                findings.add(createFinding(filePath, i + 1, line.trim()));
            }
        }
        return findings;
    }
}
