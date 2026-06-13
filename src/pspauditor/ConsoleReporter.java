package pspauditor;

import java.util.List;

/**
 * Prints audit findings and summary to the console with ANSI color codes.
 */
public class ConsoleReporter {

    // ── ANSI color codes ───────────────────────────────────────────
    private final String RESET;
    private final String BOLD;
    private final String DIM;
    private final String RED;
    private final String RED_BG;
    private final String YELLOW;
    private final String CYAN;
    private final String WHITE;
    private final String GREEN;
    private final String MAGENTA;

    public ConsoleReporter(boolean colorEnabled) {
        if (colorEnabled) {
            RESET  = "\033[0m";
            BOLD   = "\033[1m";
            DIM    = "\033[2m";
            RED    = "\033[91m";
            RED_BG = "\033[97;41m";
            YELLOW = "\033[93m";
            CYAN   = "\033[96m";
            WHITE  = "\033[97m";
            GREEN  = "\033[92m";
            MAGENTA = "\033[95m";
        } else {
            RESET = ""; BOLD = ""; DIM = ""; RED = ""; RED_BG = "";
            YELLOW = ""; CYAN = ""; WHITE = ""; GREEN = ""; MAGENTA = "";
        }
    }

    /** Prints the PSP-Auditor ASCII art banner. */
    public void printBanner() {
        System.out.println();
        System.out.println(CYAN + BOLD
            + " ____  ____  ____       _             _ _ _             " + RESET);
        System.out.println(CYAN + BOLD
            + "|  _ \\/ ___||  _ \\     / \\  _   _  __| (_) |_ ___  _ __ " + RESET);
        System.out.println(CYAN + BOLD
            + "| |_) \\___ \\| |_) |   / _ \\| | | |/ _` | | __/ _ \\| '__|" + RESET);
        System.out.println(CYAN + BOLD
            + "|  __/ ___) |  __/   / ___ \\ |_| | (_| | | || (_) | |   " + RESET);
        System.out.println(CYAN + BOLD
            + "|_|   |____/|_|     /_/   \\_\\__,_|\\__,_|_|\\__\\___/|_|   " + RESET);
        System.out.println();
        System.out.println(DIM + "  v1.0.0 — PL/SQL Server Pages Security Audit Tool" + RESET);
        System.out.println(DIM + separator() + RESET);
        System.out.println();
    }

    /** Prints all findings with color-coded severity. */
    public void printFindings(List<Finding> findings) {
        if (findings.isEmpty()) {
            System.out.println(GREEN + BOLD + "  No security findings detected. Code looks clean!" + RESET);
            return;
        }

        System.out.println(BOLD + WHITE + "  FINDINGS (" + findings.size() + ")" + RESET);
        System.out.println(DIM + separator() + RESET);

        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            String sevColor = colorForSeverity(f.getSeverity());
            String sevLabel = f.getSeverity().getLabel().toUpperCase();

            System.out.println();
            System.out.println("  " + sevColor + BOLD + "[" + sevLabel + "]" + RESET
                + " " + WHITE + BOLD + f.getRuleName() + RESET
                + " " + DIM + "(" + f.getRuleId() + ")" + RESET);
            System.out.println("  " + DIM + "File: " + RESET + CYAN + f.getFilePath()
                + ":" + f.getLineNumber() + RESET);

            String code = f.getLineContent();
            if (code.length() > 120) {
                code = code.substring(0, 117) + "...";
            }
            System.out.println("  " + DIM + "Code: " + RESET + code);
            System.out.println("  " + DIM + "Desc: " + RESET + f.getDescription());
            System.out.println("  " + GREEN + "Fix:  " + f.getRemediation() + RESET);

            if (i < findings.size() - 1) {
                System.out.println(DIM + "  " + thinSeparator() + RESET);
            }
        }
        System.out.println();
        System.out.println(DIM + separator() + RESET);
    }

    /** Prints the summary with severity counts, files scanned, and risk rating. */
    public void printSummary(List<Finding> findings, long scanTimeMs, int filesScanned) {
        int critical = 0, high = 0, medium = 0, low = 0, info = 0;
        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            switch (f.getSeverity()) {
                case CRITICAL: critical++; break;
                case HIGH:     high++;     break;
                case MEDIUM:   medium++;   break;
                case LOW:      low++;      break;
                case INFO:     info++;     break;
            }
        }

        System.out.println();
        System.out.println(BOLD + WHITE + "  SCAN SUMMARY" + RESET);
        System.out.println(DIM + separator() + RESET);
        System.out.println();
        System.out.println("  " + DIM + "Files scanned : " + RESET + WHITE + filesScanned + RESET);
        System.out.println("  " + DIM + "Scan duration : " + RESET + WHITE + scanTimeMs + " ms" + RESET);
        System.out.println("  " + DIM + "Total findings: " + RESET + WHITE + BOLD + findings.size() + RESET);
        System.out.println();
        System.out.println("  " + RED_BG + " CRITICAL " + RESET + " " + critical);
        System.out.println("  " + RED    + " HIGH     " + RESET + " " + high);
        System.out.println("  " + YELLOW + " MEDIUM   " + RESET + " " + medium);
        System.out.println("  " + CYAN   + " LOW      " + RESET + " " + low);
        System.out.println("  " + WHITE  + " INFO     " + RESET + " " + info);
        System.out.println();

        // Risk rating
        String risk;
        String riskColor;
        if (critical > 0) {
            risk = "CRITICAL RISK";
            riskColor = RED_BG;
        } else if (high > 0) {
            risk = "HIGH RISK";
            riskColor = RED;
        } else if (medium > 0) {
            risk = "MODERATE RISK";
            riskColor = YELLOW;
        } else if (low > 0 || info > 0) {
            risk = "LOW RISK";
            riskColor = CYAN;
        } else {
            risk = "CLEAN — NO ISSUES FOUND";
            riskColor = GREEN;
        }

        System.out.println("  " + DIM + "Risk Rating:  " + RESET
            + riskColor + BOLD + " " + risk + " " + RESET);
        System.out.println();
        System.out.println(DIM + separator() + RESET);
    }

    private String colorForSeverity(Severity s) {
        switch (s) {
            case CRITICAL: return RED_BG;
            case HIGH:     return RED;
            case MEDIUM:   return YELLOW;
            case LOW:      return CYAN;
            case INFO:     return WHITE;
            default:       return WHITE;
        }
    }

    private String separator() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 80; i++) {
            sb.append('\u2550'); // ═
        }
        return sb.toString();
    }

    private String thinSeparator() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 76; i++) {
            sb.append('\u2500'); // ─
        }
        return sb.toString();
    }
}
