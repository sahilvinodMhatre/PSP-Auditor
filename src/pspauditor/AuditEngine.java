package pspauditor;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Orchestrates the scanning process: walks directories, reads source files,
 * applies every registered rule, and aggregates findings.
 */
public class AuditEngine {

    private final List<String> supportedExtensions;

    private final List<VulnerabilityRule> rules;
    private int filesScanned;

    public AuditEngine(List<VulnerabilityRule> rules) {
        this.rules = rules;
        this.filesScanned = 0;
        this.supportedExtensions = new ArrayList<String>();
        String[] defaults = {
            ".sql", ".psp", ".pkb", ".pks", ".plb", ".pls",
            ".prc", ".fnc", ".trg", ".vw", ".typ", ".bdy", ".spc"
        };
        for (int i = 0; i < defaults.length; i++) {
            supportedExtensions.add(defaults[i]);
        }
    }

    /**
     * Adds a custom file extension to scan.
     * @param ext the extension (e.g. ".txt" or "txt")
     */
    public void addExtension(String ext) {
        String lower = ext.toLowerCase();
        if (!lower.startsWith(".")) {
            lower = "." + lower;
        }
        if (!supportedExtensions.contains(lower)) {
            supportedExtensions.add(lower);
        }
    }

    /**
     * Scans the given path (file or directory) and returns a sorted list of findings.
     */
    public List<Finding> scanPath(String path) {
        List<Finding> findings = new ArrayList<Finding>();
        File target = new File(path);
        if (target.isFile()) {
            findings.addAll(scanFile(target));
        } else if (target.isDirectory()) {
            scanDirectory(target, findings);
        }
        Collections.sort(findings);
        return findings;
    }

    /**
     * Scans a single file with all rules.
     */
    public List<Finding> scanFile(File file) {
        List<Finding> findings = new ArrayList<Finding>();
        if (!isSupportedFile(file.getName())) {
            return findings;
        }
        try {
            List<String> lines = readLines(file);
            String filePath = file.getAbsolutePath();
            for (int i = 0; i < rules.size(); i++) {
                VulnerabilityRule rule = rules.get(i);
                List<Finding> ruleFindings = rule.scan(filePath, lines);
                findings.addAll(ruleFindings);
            }
            filesScanned++;
        } catch (IOException e) {
            System.err.println("[WARN] Could not read file: " + file.getAbsolutePath()
                             + " (" + e.getMessage() + ")");
        }
        return findings;
    }

    /** Returns the number of files scanned so far. */
    public int getFilesScanned() {
        return filesScanned;
    }

    /** Recursively walks a directory and scans supported files. */
    private void scanDirectory(File dir, List<Finding> findings) {
        File[] children = dir.listFiles();
        if (children == null) {
            return;
        }
        for (int i = 0; i < children.length; i++) {
            File child = children[i];
            if (child.isDirectory()) {
                scanDirectory(child, findings);
            } else if (child.isFile()) {
                findings.addAll(scanFile(child));
            }
        }
    }

    /** Reads all lines from a file into a List. */
    private List<String> readLines(File file) throws IOException {
        List<String> lines = new ArrayList<String>();
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader(file));
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        } finally {
            if (reader != null) {
                try { reader.close(); } catch (IOException ignored) { }
            }
        }
        return lines;
    }

    /** Checks if a filename has a supported PL/SQL extension. */
    private boolean isSupportedFile(String filename) {
        String lower = filename.toLowerCase();
        for (int i = 0; i < supportedExtensions.size(); i++) {
            if (lower.endsWith(supportedExtensions.get(i))) {
                return true;
            }
        }
        return false;
    }
}
