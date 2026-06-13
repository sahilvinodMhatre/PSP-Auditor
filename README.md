# PSP-Auditor

**PL/SQL Server Pages (PSP) Security Source Code Audit Tool**

A CLI-based static analysis tool that scans PL/SQL Server Pages source code for insecure coding patterns and generates both colored console output and a comprehensive HTML report.

---

## Features

- **23+ Security Rules** covering Injection, XSS, Credentials, SSRF, Directory Traversal, Information Disclosure, Session Management, Access Control, and Cryptography
- **Color-coded console output** with severity-based formatting (CRITICAL → Red, HIGH → Orange, MEDIUM → Yellow, LOW → Cyan)
- **Premium HTML report** — dark-themed, responsive, with severity charts, category grouping, searchable/filterable findings table
- **Recursive directory scanning** — point it at a directory and it scans all supported file types
- **Zero dependencies** — pure Java, no external libraries required
- **Cross-platform** — works on Windows, macOS, and Linux
- **Compatible with all Java versions** (Java 6+)
- **CI/CD friendly** — returns exit codes based on findings severity

## Prerequisites

- **Java Development Kit (JDK) 6 or later** — any vendor (Oracle, OpenJDK, Amazon Corretto, etc.)

## Quick Start

### Build

**Windows:**
```cmd
build.bat
```

**macOS / Linux:**
```bash
chmod +x build.sh
./build.sh
```

### Run

**Scan a file:**
```cmd
java -cp bin pspauditor.PSPAuditor -i sample/vulnerable_sample.sql
```

**Scan a directory:**
```cmd
java -cp bin pspauditor.PSPAuditor -i ./src/plsql/ -o audit-report.html
```

**Scan a directory and include custom extensions (e.g. .txt files):**
```cmd
java -cp bin pspauditor.PSPAuditor -i ./src/plsql/ -e .txt
```

**Disable colors (for piping/logging):**
```cmd
java -cp bin pspauditor.PSPAuditor -i myapp.sql --no-color
```

### Using the run wrapper

```cmd
run.bat -i sample/vulnerable_sample.sql -o report.html
```

## CLI Options

| Option | Description |
|:--|:--|
| `-i, --input <path>` | Path to PL/SQL file or directory to scan (**required**) |
| `-o, --output <path>` | Path for HTML report (default: `psp-audit-report.html`) |
| `-e, --ext <exts>` | Comma-separated list of custom file extensions (e.g. `.txt,.inc`) |
| `--no-color` | Disable ANSI color codes in console output |
| `-h, --help` | Show help message |
| `-v, --version` | Show version |

## Supported File Types

`.sql` `.psp` `.pkb` `.pks` `.plb` `.pls` `.prc` `.fnc` `.trg` `.vw` `.typ` `.bdy` `.spc`

*(You can also scan any custom extension using the `-e` flag)*

## Security Rules

| ID | Rule Name | Category | Severity |
|:--|:--|:--|:--|
| PSP-INJ-001 | SQL Injection | Injection | 🔴 CRITICAL |
| PSP-XSS-001 | Cross-Site Scripting (XSS) | XSS | 🟠 HIGH |
| PSP-INJ-002 | Dynamic ORDER BY | Injection | 🟠 HIGH |
| PSP-INJ-003 | OS Command Injection | Injection | 🔴 CRITICAL |
| PSP-INJ-004 | LDAP Injection | Injection | 🟠 HIGH |
| PSP-INJ-005 | XML/XPath Injection | Injection | 🟠 HIGH |
| PSP-CRED-001 | Hardcoded Password | Credentials | 🟠 HIGH |
| PSP-CRED-002 | Hardcoded API Key/Secret | Credentials | 🟠 HIGH |
| PSP-CRED-003 | Plaintext Password Storage | Credentials | 🔴 CRITICAL |
| PSP-SSRF-001 | SSRF via UTL_HTTP | Data Exposure | 🟠 HIGH |
| PSP-SSRF-002 | Unrestricted UTL_TCP | Data Exposure | 🟠 HIGH |
| PSP-PATH-001 | Directory Traversal (UTL_FILE) | Data Exposure | 🟠 HIGH |
| PSP-EXFIL-001 | DNS Data Exfiltration | Data Exposure | 🟠 HIGH |
| PSP-EXFIL-002 | HTTP Data Exfiltration | Data Exposure | 🟠 HIGH |
| PSP-INFO-001 | Verbose Error Disclosure | Info Disclosure | 🟡 MEDIUM |
| PSP-INFO-002 | Debug Backtrace Exposure | Info Disclosure | 🟡 MEDIUM |
| PSP-INFO-003 | OWA_UTIL Sensitive Exposure | Info Disclosure | 🟡 MEDIUM |
| PSP-SESS-001 | Insecure Cookie Handling | Session Mgmt | 🟠 HIGH |
| PSP-AUTH-001 | Definer Rights Procedure | Access Control | 🟡 MEDIUM |
| PSP-AUTH-002 | GRANT to PUBLIC | Access Control | 🟠 HIGH |
| PSP-AUTH-003 | Sensitive Package Direct Access | Access Control | 🟠 HIGH |
| PSP-CRYPTO-001 | Weak Cryptography | Cryptography | 🟡 MEDIUM |
| PSP-MISC-001 | Autonomous Transaction Misuse | Access Control | 🟡 MEDIUM |

## Exit Codes

| Code | Meaning |
|:--|:--|
| `0` | No CRITICAL or HIGH findings |
| `1` | CRITICAL findings detected |
| `2` | HIGH findings detected (no CRITICAL) |

This makes PSP-Auditor suitable for use in CI/CD pipelines as a quality gate.

## Project Structure

```
PSP-Auditor/
├── src/pspauditor/
│   ├── PSPAuditor.java             # CLI entry point
│   ├── Severity.java               # Severity enum
│   ├── Finding.java                # Finding data class
│   ├── VulnerabilityRule.java      # Abstract rule base
│   ├── PatternRule.java            # Regex-based rule
│   ├── SqlInjectionRule.java       # Multi-pattern SQL injection
│   ├── XssRule.java                # Context-aware XSS detection
│   ├── RuleRegistry.java           # Rule factory (all 23 rules)
│   ├── AuditEngine.java            # File scanner + orchestrator
│   ├── ConsoleReporter.java        # Colored terminal output
│   └── HtmlReportGenerator.java    # HTML report generator
├── sample/
│   └── vulnerable_sample.sql       # Test file with 40+ vulnerabilities
├── build.bat / build.sh            # Build scripts
├── run.bat / run.sh                # Run wrappers
└── README.md
```

## License

This project is licensed under the GNU General Public License v3.0 (GPL-3.0). See the `LICENSE` file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add new rules in `RuleRegistry.java` (simple patterns) or as new classes extending `VulnerabilityRule`
4. Test against the sample file
5. Submit a pull request
