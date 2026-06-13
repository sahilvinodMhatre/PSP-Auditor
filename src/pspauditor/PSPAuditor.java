package pspauditor;

import java.io.File;
import java.util.Collections;
import java.util.List;

/**
 * PSP-Auditor — PL/SQL Server Pages Security Audit Tool.
 *
 * Scans PL/SQL source files for insecure coding patterns and produces
 * a color-coded console report and a comprehensive HTML report.
 */
public class PSPAuditor {

    private static final String VERSION = "1.0.0";

    public static void main(String[] args) {
        String inputPath = null;
        String outputPath = "psp-audit-report.html";
        boolean colorEnabled = true;
        java.util.List<String> customExts = new java.util.ArrayList<String>();

        // ── Parse CLI arguments ────────────────────────────────────
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("-h".equals(arg) || "--help".equals(arg)) {
                printUsage();
                System.exit(0);
            } else if ("-v".equals(arg) || "--version".equals(arg)) {
                System.out.println("PSP-Auditor v" + VERSION);
                System.exit(0);
            } else if ("--no-color".equals(arg)) {
                colorEnabled = false;
            } else if ("-i".equals(arg) || "--input".equals(arg)) {
                if (i + 1 < args.length) {
                    inputPath = args[++i];
                } else {
                    System.err.println("Error: --input requires a path argument.");
                    System.exit(1);
                }
            } else if ("-o".equals(arg) || "--output".equals(arg)) {
                if (i + 1 < args.length) {
                    outputPath = args[++i];
                } else {
                    System.err.println("Error: --output requires a path argument.");
                    System.exit(1);
                }
            } else if ("-e".equals(arg) || "--ext".equals(arg)) {
                if (i + 1 < args.length) {
                    String[] exts = args[++i].split(",");
                    for (int j = 0; j < exts.length; j++) {
                        String ext = exts[j].trim();
                        if (ext.length() > 0) {
                            customExts.add(ext);
                        }
                    }
                } else {
                    System.err.println("Error: --ext requires a comma-separated list of extensions.");
                    System.exit(1);
                }
            } else if (arg.startsWith("-")) {
                System.err.println("Error: Unknown option '" + arg + "'");
                printUsage();
                System.exit(1);
            } else {
                // Positional argument treated as input
                inputPath = arg;
            }
        }

        if (inputPath == null) {
            System.err.println("Error: No input path specified. Use -i <path> or --input <path>.");
            System.err.println();
            printUsage();
            System.exit(1);
        }

        File inputFile = new File(inputPath);
        if (!inputFile.exists()) {
            System.err.println("Error: Input path does not exist: " + inputPath);
            System.exit(1);
        }

        // ── Initialize ────────────────────────────────────────────
        ConsoleReporter console = new ConsoleReporter(colorEnabled);
        console.printBanner();

        System.out.println("  Scanning: " + inputFile.getAbsolutePath());
        System.out.println();

        // ── Scan ──────────────────────────────────────────────────
        List<VulnerabilityRule> rules = RuleRegistry.getAllRules();
        AuditEngine engine = new AuditEngine(rules);
        
        for (int i = 0; i < customExts.size(); i++) {
            engine.addExtension(customExts.get(i));
        }

        long startTime = System.currentTimeMillis();
        List<Finding> findings = engine.scanPath(inputFile.getAbsolutePath());
        long endTime = System.currentTimeMillis();
        long duration = endTime - startTime;

        Collections.sort(findings);

        // ── Console Report ────────────────────────────────────────
        console.printFindings(findings);
        console.printSummary(findings, duration, engine.getFilesScanned());

        // ── HTML Report ───────────────────────────────────────────
        HtmlReportGenerator htmlGen = new HtmlReportGenerator();
        try {
            htmlGen.generate(findings, outputPath, engine.getFilesScanned(), duration);
            System.out.println();
            System.out.println("  Report saved to: " + new File(outputPath).getAbsolutePath());
            System.out.println();
        } catch (Exception e) {
            System.err.println("Error: Could not write HTML report: " + e.getMessage());
        }

        // ── Exit code ─────────────────────────────────────────────
        boolean hasCritical = false;
        boolean hasHigh = false;
        for (int i = 0; i < findings.size(); i++) {
            Severity s = findings.get(i).getSeverity();
            if (s == Severity.CRITICAL) { hasCritical = true; }
            if (s == Severity.HIGH)     { hasHigh = true; }
        }

        if (hasCritical) {
            System.exit(1);
        } else if (hasHigh) {
            System.exit(2);
        } else {
            System.exit(0);
        }
    }

    private static void printUsage() {
        System.out.println("PSP-Auditor v" + VERSION + " — PL/SQL Server Pages Security Audit Tool");
        System.out.println();
        System.out.println("Usage: java -cp bin pspauditor.PSPAuditor [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  -i, --input <path>    Path to PL/SQL file or directory to scan (required)");
        System.out.println("  -o, --output <path>   Path for HTML report output (default: psp-audit-report.html)");
        System.out.println("  -e, --ext <exts>      Comma-separated list of custom file extensions (e.g., .txt,.inc)");
        System.out.println("      --no-color        Disable colored console output");
        System.out.println("  -h, --help            Show this help message");
        System.out.println("  -v, --version         Show version information");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  java -cp bin pspauditor.PSPAuditor -i ./src/plsql/");
        System.out.println("  java -cp bin pspauditor.PSPAuditor -i myapp.sql -o report.html");
        System.out.println("  java -cp bin pspauditor.PSPAuditor -i ./project/ --no-color");
        System.out.println();
        System.out.println("Supported file types:");
        System.out.println("  .sql .psp .pkb .pks .plb .pls .prc .fnc .trg .vw .typ .bdy .spc");
        System.out.println();
        System.out.println("Exit codes:");
        System.out.println("  0  No critical or high findings");
        System.out.println("  1  Critical findings detected");
        System.out.println("  2  High findings detected (no critical)");
    }
}
