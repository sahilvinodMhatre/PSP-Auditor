package pspauditor;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Complex rule that detects SQL injection vulnerabilities through multiple
 * patterns covering EXECUTE IMMEDIATE, DBMS_SQL.PARSE, and dynamic cursors.
 */
public class SqlInjectionRule extends VulnerabilityRule {

    private static final int FLAGS = Pattern.CASE_INSENSITIVE;

    private final Pattern[] patterns;
    private final String[] patternDescriptions;

    public SqlInjectionRule() {
        patterns = new Pattern[] {
            // EXECUTE IMMEDIATE with concatenation
            Pattern.compile("EXECUTE\\s+IMMEDIATE\\s+.*\\|\\|", FLAGS),
            // EXECUTE IMMEDIATE with paren and concatenation
            Pattern.compile("EXECUTE\\s+IMMEDIATE\\s*\\(.*\\|\\|", FLAGS),
            // DBMS_SQL.PARSE with concatenation
            Pattern.compile("DBMS_SQL\\.PARSE\\s*\\(.*\\|\\|", FLAGS),
            // OPEN cursor FOR with concatenation
            Pattern.compile("OPEN\\s+\\S+\\s+FOR\\s+.*\\|\\|", FLAGS),
            // String built with SELECT/INSERT/UPDATE/DELETE and concatenation
            Pattern.compile("'\\s*(SELECT|INSERT|UPDATE|DELETE)\\s+.*'\\s*\\|\\|", FLAGS),
            // Concatenation into SQL string variable
            Pattern.compile(":=\\s*'\\s*(SELECT|INSERT|UPDATE|DELETE)\\s+.*\\|\\|", FLAGS)
        };
        patternDescriptions = new String[] {
            "EXECUTE IMMEDIATE with string concatenation",
            "EXECUTE IMMEDIATE (parenthesized) with string concatenation",
            "DBMS_SQL.PARSE with string concatenation",
            "Dynamic cursor OPEN...FOR with string concatenation",
            "SQL string literal with concatenation",
            "SQL string assignment with concatenation"
        };
    }

    public String getId() { return "PSP-INJ-001"; }
    public String getName() { return "SQL Injection"; }
    public String getCategory() { return "Injection"; }
    public Severity getSeverity() { return Severity.CRITICAL; }

    public String getDescription() {
        return "Dynamic SQL constructed using string concatenation with user input. "
             + "This allows attackers to inject arbitrary SQL commands.";
    }

    public String getRemediation() {
        return "Use bind variables with EXECUTE IMMEDIATE ... USING or "
             + "DBMS_SQL.BIND_VARIABLE. Never concatenate user input into SQL strings.";
    }

    public List<Finding> scan(String filePath, List<String> lines) {
        List<Finding> findings = new ArrayList<Finding>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            // Skip comment lines
            String trimmed = line.trim();
            if (trimmed.startsWith("--")) {
                continue;
            }
            for (int p = 0; p < patterns.length; p++) {
                Matcher m = patterns[p].matcher(line);
                if (m.find()) {
                    findings.add(createFinding(filePath, i + 1, trimmed));
                    break; // one finding per line
                }
            }
        }
        return findings;
    }
}
