package pspauditor;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Context-aware XSS detection rule.
 * Flags HTP.PRINT/PRN/P calls that concatenate variables without HTF.ESCAPE_SC.
 */
public class XssRule extends VulnerabilityRule {

    private static final int FLAGS = Pattern.CASE_INSENSITIVE;

    /** Matches HTP output calls that include concatenation. */
    private final Pattern htpWithConcat;

    /** Matches the safe escaping function. */
    private final Pattern escapeSc;

    /** Matches HTF helper functions with concatenation. */
    private final Pattern htfWithConcat;

    public XssRule() {
        htpWithConcat = Pattern.compile(
            "HTP\\.(PRINT|PRN|P)\\s*\\(.*\\|\\|", FLAGS);
        escapeSc = Pattern.compile(
            "(HTF\\.ESCAPE_SC|ESCAPE_SC|HTF\\.ESCAPE_URL|DBMS_XMLGEN\\.CONVERT)", FLAGS);
        htfWithConcat = Pattern.compile(
            "HTF\\.(ANCHOR2?|IMG|PARA|LISTITEM|TABLEDATA|TABLEHEADER)\\s*\\(.*\\|\\|", FLAGS);
    }

    public String getId() { return "PSP-XSS-001"; }
    public String getName() { return "Cross-Site Scripting (XSS)"; }
    public String getCategory() { return "XSS"; }
    public Severity getSeverity() { return Severity.HIGH; }

    public String getDescription() {
        return "User-supplied input is rendered in HTML output via HTP.PRINT/PRN/P "
             + "without proper encoding. This allows attackers to inject malicious scripts.";
    }

    public String getRemediation() {
        return "Wrap all user-supplied variables with HTF.ESCAPE_SC() before passing "
             + "them to HTP.PRINT, HTP.PRN, HTP.P, or HTF output functions.";
    }

    public List<Finding> scan(String filePath, List<String> lines) {
        List<Finding> findings = new ArrayList<Finding>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            String trimmed = line.trim();
            if (trimmed.startsWith("--")) {
                continue;
            }

            boolean isVulnerable = false;

            // Check HTP.PRINT/PRN/P with concatenation but without escaping
            Matcher htpMatch = htpWithConcat.matcher(line);
            if (htpMatch.find()) {
                Matcher safeMatch = escapeSc.matcher(line);
                if (!safeMatch.find()) {
                    isVulnerable = true;
                }
            }

            // Check HTF helper functions with concatenation
            if (!isVulnerable) {
                Matcher htfMatch = htfWithConcat.matcher(line);
                if (htfMatch.find()) {
                    Matcher safeMatch = escapeSc.matcher(line);
                    if (!safeMatch.find()) {
                        isVulnerable = true;
                    }
                }
            }

            if (isVulnerable) {
                findings.add(createFinding(filePath, i + 1, trimmed));
            }
        }
        return findings;
    }
}
