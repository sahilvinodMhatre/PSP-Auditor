package pspauditor;

import java.util.ArrayList;
import java.util.List;

/**
 * Factory class that creates and returns all vulnerability detection rules.
 * Rules cover: Injection, XSS, Credentials, Data Exposure, Information Disclosure,
 * Session Management, Access Control, and Cryptography.
 */
public class RuleRegistry {

    /**
     * Returns a list containing every registered vulnerability rule.
     */
    public static List<VulnerabilityRule> getAllRules() {
        List<VulnerabilityRule> rules = new ArrayList<VulnerabilityRule>();

        // ── Complex rules ──────────────────────────────────────────────
        rules.add(new SqlInjectionRule());
        rules.add(new XssRule());

        // ── Injection ──────────────────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-INJ-002", "Dynamic ORDER BY", "Injection", Severity.HIGH,
            "Dynamic ORDER BY clause constructed with concatenation may allow SQL injection through column name manipulation.",
            "Validate sort columns against an allow-list. Use DBMS_ASSERT.SIMPLE_SQL_NAME() for identifier validation.",
            "ORDER\\s+BY\\s+.*\\|\\|", true));

        rules.add(new PatternRule(
            "PSP-INJ-003", "OS Command Injection", "Injection", Severity.CRITICAL,
            "User input used in OS command execution via DBMS_SCHEDULER or Java stored procedures.",
            "Never pass user input to DBMS_SCHEDULER.CREATE_JOB or external job arguments. Validate and sanitize all input.",
            "DBMS_SCHEDULER\\.(CREATE_JOB|SET_JOB_ARGUMENT_VALUE)\\s*\\(.*\\|\\|", true));

        rules.add(new PatternRule(
            "PSP-INJ-004", "LDAP Injection", "Injection", Severity.HIGH,
            "User input concatenated into LDAP filter strings via DBMS_LDAP.",
            "Escape special LDAP characters (*, (, ), \\, NUL) in user input before constructing filter strings.",
            "DBMS_LDAP.*\\|\\|", true));

        rules.add(new PatternRule(
            "PSP-INJ-005", "XML/XPath Injection", "Injection", Severity.HIGH,
            "User input embedded in XML queries without sanitization.",
            "Use parameterized XML queries. Validate and escape XML special characters in user input.",
            "(XMLQUERY|EXTRACTVALUE|XMLTYPE)\\s*\\(.*\\|\\|", true));

        // ── Credentials ────────────────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-CRED-001", "Hardcoded Password", "Credentials", Severity.HIGH,
            "Potential hardcoded password found in source code.",
            "Store credentials in Oracle Wallet, environment variables, or a secure vault. Never hardcode passwords in source.",
            "(password|passwd|pwd)\\s*(:=|=>|=)\\s*'[^']+'", true));

        rules.add(new PatternRule(
            "PSP-CRED-002", "Hardcoded API Key/Secret", "Credentials", Severity.HIGH,
            "Potential hardcoded API key or secret token found in source code.",
            "Use Oracle Wallet or environment variables for API keys and secrets.",
            "(api[_-]?key|apikey|secret[_-]?key|secret|access[_-]?key|auth[_-]?token)\\s*(:=|=>|=)\\s*'[^']+'", true));

        rules.add(new PatternRule(
            "PSP-CRED-003", "Plaintext Password Storage", "Credentials", Severity.CRITICAL,
            "Password appears to be stored without hashing in an INSERT or UPDATE statement.",
            "Hash passwords using DBMS_CRYPTO.HASH with a unique salt per user. Never store plaintext passwords.",
            "(INSERT|UPDATE)\\s+.*password.*VALUES?\\s*\\(", true));

        // ── Data Exposure ──────────────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-SSRF-001", "SSRF via UTL_HTTP", "Data Exposure", Severity.HIGH,
            "User-controlled URL passed to UTL_HTTP may enable Server-Side Request Forgery.",
            "Validate URLs against an allow-list of permitted domains. Use Oracle Network ACLs to restrict outbound connections.",
            "UTL_HTTP\\.(BEGIN_REQUEST|REQUEST)\\s*\\(.*\\|\\|", true));

        rules.add(new PatternRule(
            "PSP-SSRF-002", "Unrestricted UTL_TCP", "Data Exposure", Severity.HIGH,
            "UTL_TCP used with dynamic host/port may allow unauthorized network access.",
            "Restrict UTL_TCP usage with Oracle Network ACLs. Validate host and port parameters.",
            "UTL_TCP\\.OPEN_CONNECTION\\s*\\(", true));

        rules.add(new PatternRule(
            "PSP-PATH-001", "Directory Traversal via UTL_FILE", "Data Exposure", Severity.HIGH,
            "User input in UTL_FILE operations may allow reading or writing arbitrary files.",
            "Validate filenames against an allow-list. Strip path separators (/, ..) from user input. Use restricted directory objects.",
            "UTL_FILE\\.(FOPEN|FREMOVE|FRENAME)\\s*\\(.*\\|\\|", true));

        rules.add(new PatternRule(
            "PSP-EXFIL-001", "DNS Data Exfiltration", "Data Exposure", Severity.HIGH,
            "UTL_INADDR.GET_HOST_ADDRESS used with dynamic input may enable data exfiltration via DNS lookups.",
            "Restrict UTL_INADDR usage. Revoke EXECUTE from PUBLIC. Use Network ACLs.",
            "UTL_INADDR\\.GET_HOST_ADDRESS\\s*\\(.*\\|\\|", true));

        rules.add(new PatternRule(
            "PSP-EXFIL-002", "HTTP Data Exfiltration", "Data Exposure", Severity.HIGH,
            "UTL_HTTP.REQUEST used with dynamic data may enable out-of-band data exfiltration.",
            "Restrict UTL_HTTP usage with Network ACLs. Monitor outbound HTTP traffic from the database.",
            "UTL_HTTP\\.REQUEST\\s*\\(.*\\|\\|", true));

        // ── Information Disclosure ─────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-INFO-001", "Verbose Error Disclosure", "Information Disclosure", Severity.MEDIUM,
            "Database error details (SQLERRM/SQLCODE) displayed to users may reveal internal database structure.",
            "Log errors server-side to a secure table. Display a generic error message to users.",
            "HTP\\.(PRINT|PRN|P)\\s*\\(.*SQLERRM", true));

        rules.add(new PatternRule(
            "PSP-INFO-002", "Debug Backtrace Exposure", "Information Disclosure", Severity.MEDIUM,
            "PL/SQL error backtrace exposed to users reveals internal code structure and line numbers.",
            "Remove DBMS_UTILITY.FORMAT_ERROR_BACKTRACE from user-facing output. Log to a secure audit table instead.",
            "HTP\\.(PRINT|PRN|P)\\s*\\(.*FORMAT_ERROR_BACKTRACE", true));

        rules.add(new PatternRule(
            "PSP-INFO-003", "OWA_UTIL Sensitive Exposure", "Information Disclosure", Severity.MEDIUM,
            "Use of OWA_UTIL procedures that can expose source code or system information.",
            "Remove or restrict access to OWA_UTIL.SHOWSOURCE, CELLSPRINT, and SIGNATURE in production.",
            "OWA_UTIL\\.(SHOWSOURCE|CELLSPRINT|SIGNATURE|SHOW_QUERY_COLUMNS)", true));

        // ── Session Management ─────────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-SESS-001", "Insecure Cookie Handling", "Session Management", Severity.HIGH,
            "OWA_COOKIE.SEND used without Secure/HttpOnly flags, making cookies vulnerable to interception and XSS theft.",
            "Set Secure, HttpOnly, and SameSite flags on all session cookies. Use HTTPS for all traffic.",
            "OWA_COOKIE\\.SEND\\s*\\(", true));

        // ── Access Control ─────────────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-AUTH-001", "Definer Rights Procedure", "Access Control", Severity.MEDIUM,
            "Procedure explicitly uses AUTHID DEFINER, running with the owner's privileges rather than the caller's.",
            "Use AUTHID CURRENT_USER (invoker's rights) for procedures that handle user input or perform sensitive operations.",
            "AUTHID\\s+DEFINER", true));

        rules.add(new PatternRule(
            "PSP-AUTH-002", "GRANT to PUBLIC", "Access Control", Severity.HIGH,
            "Granting privileges to PUBLIC makes them available to all database users, violating least privilege.",
            "Grant privileges to specific roles or users instead of PUBLIC. Revoke unnecessary PUBLIC grants.",
            "GRANT\\s+.*\\s+TO\\s+PUBLIC", true));

        rules.add(new PatternRule(
            "PSP-AUTH-003", "Sensitive Package Direct Access", "Access Control", Severity.HIGH,
            "Direct usage of sensitive Oracle SYS-owned packages that should be wrapped and restricted.",
            "Wrap sensitive package calls in validated procedures. Revoke direct EXECUTE from PUBLIC on sensitive packages.",
            "SYS\\.(UTL_FILE|UTL_HTTP|UTL_TCP|UTL_SMTP|DBMS_SQL|DBMS_LDAP|DBMS_SCHEDULER)", true));

        // ── Cryptography ───────────────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-CRYPTO-001", "Weak Cryptography", "Cryptography", Severity.MEDIUM,
            "Use of weak or obsolete cryptographic algorithms (DES, MD5) that are vulnerable to attacks.",
            "Use AES-256 for encryption (DBMS_CRYPTO.ENCRYPT_AES256) and SHA-256 or SHA-512 for hashing.",
            "(ENCRYPT_DES|HASH_MD5|DES_CBC_MODE|ENCRYPT_3DES_2KEY)", true));

        // ── Miscellaneous ──────────────────────────────────────────────
        rules.add(new PatternRule(
            "PSP-MISC-001", "Autonomous Transaction Misuse", "Access Control", Severity.MEDIUM,
            "PRAGMA AUTONOMOUS_TRANSACTION in combination with dynamic SQL may enable privilege escalation.",
            "Audit all autonomous transactions for security implications. Avoid combining with EXECUTE IMMEDIATE.",
            "PRAGMA\\s+AUTONOMOUS_TRANSACTION", true));

        return rules;
    }
}
