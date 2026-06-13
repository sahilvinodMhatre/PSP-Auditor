package pspauditor;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Generates a self-contained, premium dark-themed HTML security audit report.
 * All CSS and JavaScript are inlined — no external dependencies.
 */
public class HtmlReportGenerator {

    public void generate(List<Finding> findings, String outputPath,
                         int filesScanned, long scanTimeMs) throws IOException {

        int critical = 0, high = 0, medium = 0, low = 0, info = 0;
        for (int i = 0; i < findings.size(); i++) {
            switch (findings.get(i).getSeverity()) {
                case CRITICAL: critical++; break;
                case HIGH:     high++;     break;
                case MEDIUM:   medium++;   break;
                case LOW:      low++;      break;
                case INFO:     info++;     break;
            }
        }

        String scanDate = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
        int total = findings.size();

        // Group findings by category
        Map<String, List<Finding>> byCategory = new LinkedHashMap<String, List<Finding>>();
        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            String cat = f.getCategory();
            List<Finding> list = byCategory.get(cat);
            if (list == null) {
                list = new ArrayList<Finding>();
                byCategory.put(cat, list);
            }
            list.add(f);
        }

        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
        html.append("<meta charset=\"UTF-8\">\n");
        html.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
        html.append("<title>PSP Security Audit Report</title>\n");
        appendStyles(html);
        html.append("</head>\n<body>\n");

        // ── Header ─────────────────────────────────────────────────
        html.append("<header class=\"header\">\n");
        html.append("  <div class=\"header-content\">\n");
        html.append("    <div class=\"header-left\">\n");
        html.append("      <h1 class=\"title\"><span class=\"title-icon\">\u26a0</span> PSP Security Audit Report</h1>\n");
        html.append("      <p class=\"subtitle\">PL/SQL Server Pages &mdash; Source Code Security Analysis</p>\n");
        html.append("    </div>\n");
        html.append("    <div class=\"header-right\">\n");
        html.append("      <div class=\"meta-item\"><span class=\"meta-label\">Scan Date</span><span class=\"meta-value\">"
            + esc(scanDate) + "</span></div>\n");
        html.append("      <div class=\"meta-item\"><span class=\"meta-label\">Duration</span><span class=\"meta-value\">"
            + scanTimeMs + " ms</span></div>\n");
        html.append("      <div class=\"meta-item\"><span class=\"meta-label\">Files Scanned</span><span class=\"meta-value\">"
            + filesScanned + "</span></div>\n");
        html.append("    </div>\n");
        html.append("  </div>\n");
        html.append("</header>\n\n");

        html.append("<main class=\"container\">\n");

        // ── Risk Banner ────────────────────────────────────────────
        String riskLevel, riskClass;
        if (critical > 0) { riskLevel = "CRITICAL RISK"; riskClass = "risk-critical"; }
        else if (high > 0) { riskLevel = "HIGH RISK"; riskClass = "risk-high"; }
        else if (medium > 0) { riskLevel = "MODERATE RISK"; riskClass = "risk-medium"; }
        else if (total > 0) { riskLevel = "LOW RISK"; riskClass = "risk-low"; }
        else { riskLevel = "CLEAN"; riskClass = "risk-clean"; }

        html.append("<div class=\"risk-banner " + riskClass + "\">\n");
        html.append("  <span class=\"risk-label\">Overall Risk Assessment:</span>\n");
        html.append("  <span class=\"risk-value\">" + riskLevel + "</span>\n");
        html.append("</div>\n\n");

        // ── Summary Cards ──────────────────────────────────────────
        html.append("<section class=\"summary-cards\">\n");
        appendCard(html, "Total", total, "card-total");
        appendCard(html, "Critical", critical, "card-critical");
        appendCard(html, "High", high, "card-high");
        appendCard(html, "Medium", medium, "card-medium");
        appendCard(html, "Low", low, "card-low");
        html.append("</section>\n\n");

        // ── Severity Distribution Chart ────────────────────────────
        html.append("<section class=\"chart-section\">\n");
        html.append("  <h2 class=\"section-title\">Severity Distribution</h2>\n");
        html.append("  <div class=\"bar-chart\">\n");
        if (total > 0) {
            appendBar(html, "Critical", critical, total, "#ff4757");
            appendBar(html, "High", high, total, "#ff6b6b");
            appendBar(html, "Medium", medium, total, "#ffa502");
            appendBar(html, "Low", low, total, "#1e90ff");
            appendBar(html, "Info", info, total, "#a4b0be");
        } else {
            html.append("    <p class=\"no-data\">No findings to display.</p>\n");
        }
        html.append("  </div>\n");
        html.append("</section>\n\n");

        // ── Findings by Category ───────────────────────────────────
        html.append("<section class=\"category-section\">\n");
        html.append("  <h2 class=\"section-title\">Findings by Category</h2>\n");
        for (Map.Entry<String, List<Finding>> entry : byCategory.entrySet()) {
            String cat = entry.getKey();
            List<Finding> catFindings = entry.getValue();
            html.append("  <details class=\"category-group\" open>\n");
            html.append("    <summary class=\"category-header\">\n");
            html.append("      <span class=\"category-name\">" + esc(cat) + "</span>\n");
            html.append("      <span class=\"category-count\">" + catFindings.size() + " finding"
                + (catFindings.size() != 1 ? "s" : "") + "</span>\n");
            html.append("    </summary>\n");
            html.append("    <div class=\"category-body\">\n");
            for (int i = 0; i < catFindings.size(); i++) {
                Finding f = catFindings.get(i);
                String sevClass = "sev-" + f.getSeverity().name().toLowerCase();
                html.append("      <div class=\"finding-card " + sevClass + "\">\n");
                html.append("        <div class=\"finding-header\">\n");
                html.append("          <span class=\"badge " + sevClass + "\">"
                    + esc(f.getSeverity().getLabel()) + "</span>\n");
                html.append("          <span class=\"finding-rule\">" + esc(f.getRuleId())
                    + " &mdash; " + esc(f.getRuleName()) + "</span>\n");
                html.append("        </div>\n");
                html.append("        <div class=\"finding-meta\">\n");
                html.append("          <span class=\"file-path\">" + esc(f.getFilePath())
                    + ":" + f.getLineNumber() + "</span>\n");
                html.append("        </div>\n");
                html.append("        <pre class=\"code-snippet\">" + esc(f.getLineContent()) + "</pre>\n");
                html.append("        <p class=\"finding-desc\">" + esc(f.getDescription()) + "</p>\n");
                html.append("        <div class=\"remediation\"><strong>Remediation:</strong> "
                    + esc(f.getRemediation()) + "</div>\n");
                html.append("      </div>\n");
            }
            html.append("    </div>\n");
            html.append("  </details>\n");
        }
        html.append("</section>\n\n");

        // ── Detailed Findings Table ────────────────────────────────
        html.append("<section class=\"table-section\">\n");
        html.append("  <h2 class=\"section-title\">All Findings</h2>\n");

        // Filter bar
        html.append("  <div class=\"filter-bar\">\n");
        html.append("    <input type=\"text\" id=\"searchBox\" class=\"search-box\" placeholder=\"Search findings...\" onkeyup=\"filterTable()\">\n");
        html.append("    <div class=\"filter-buttons\">\n");
        html.append("      <button class=\"filter-btn active\" onclick=\"toggleFilter(this,'all')\">All (" + total + ")</button>\n");
        html.append("      <button class=\"filter-btn sev-critical\" onclick=\"toggleFilter(this,'CRITICAL')\">Critical (" + critical + ")</button>\n");
        html.append("      <button class=\"filter-btn sev-high\" onclick=\"toggleFilter(this,'HIGH')\">High (" + high + ")</button>\n");
        html.append("      <button class=\"filter-btn sev-medium\" onclick=\"toggleFilter(this,'MEDIUM')\">Medium (" + medium + ")</button>\n");
        html.append("      <button class=\"filter-btn sev-low\" onclick=\"toggleFilter(this,'LOW')\">Low (" + low + ")</button>\n");
        html.append("    </div>\n");
        html.append("    <span id=\"visibleCount\" class=\"visible-count\">" + total + " findings</span>\n");
        html.append("  </div>\n");

        html.append("  <div class=\"table-wrapper\">\n");
        html.append("  <table class=\"findings-table\" id=\"findingsTable\">\n");
        html.append("    <thead><tr>\n");
        html.append("      <th>#</th><th>Severity</th><th>Rule ID</th><th>Rule Name</th><th>File</th><th>Line</th>\n");
        html.append("    </tr></thead>\n");
        html.append("    <tbody>\n");

        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            String sevClass = "sev-" + f.getSeverity().name().toLowerCase();
            String sevName = f.getSeverity().name();
            // Extract just the filename from the path
            String fileName = f.getFilePath();
            int lastSep = fileName.lastIndexOf(File.separatorChar);
            if (lastSep < 0) { lastSep = fileName.lastIndexOf('/'); }
            if (lastSep >= 0) { fileName = fileName.substring(lastSep + 1); }

            html.append("      <tr class=\"finding-row\" data-severity=\"" + sevName
                + "\" onclick=\"toggleDetail(this)\">\n");
            html.append("        <td>" + (i + 1) + "</td>\n");
            html.append("        <td><span class=\"badge " + sevClass + "\">"
                + esc(f.getSeverity().getLabel()) + "</span></td>\n");
            html.append("        <td class=\"mono\">" + esc(f.getRuleId()) + "</td>\n");
            html.append("        <td>" + esc(f.getRuleName()) + "</td>\n");
            html.append("        <td class=\"mono\" title=\"" + esc(f.getFilePath()) + "\">"
                + esc(fileName) + "</td>\n");
            html.append("        <td>" + f.getLineNumber() + "</td>\n");
            html.append("      </tr>\n");
            html.append("      <tr class=\"detail-row\" style=\"display:none\">\n");
            html.append("        <td colspan=\"6\">\n");
            html.append("          <div class=\"detail-content\">\n");
            html.append("            <div class=\"detail-file\"><strong>Full Path:</strong> "
                + esc(f.getFilePath()) + "</div>\n");
            html.append("            <pre class=\"code-snippet\">" + esc(f.getLineContent()) + "</pre>\n");
            html.append("            <p><strong>Description:</strong> " + esc(f.getDescription()) + "</p>\n");
            html.append("            <div class=\"remediation\"><strong>Remediation:</strong> "
                + esc(f.getRemediation()) + "</div>\n");
            html.append("          </div>\n");
            html.append("        </td>\n");
            html.append("      </tr>\n");
        }

        html.append("    </tbody>\n");
        html.append("  </table>\n");
        html.append("  </div>\n");
        html.append("</section>\n\n");

        html.append("</main>\n\n");

        // ── Footer ─────────────────────────────────────────────────
        html.append("<footer class=\"footer\">\n");
        html.append("  <p>Generated by <strong>PSP-Auditor v1.0.0</strong> on " + esc(scanDate) + "</p>\n");
        html.append("  <p class=\"footer-sub\">PL/SQL Server Pages Security Audit Tool</p>\n");
        html.append("</footer>\n");

        appendScript(html);
        html.append("</body>\n</html>\n");

        // Write file
        FileWriter writer = null;
        try {
            writer = new FileWriter(outputPath);
            writer.write(html.toString());
        } finally {
            if (writer != null) {
                try { writer.close(); } catch (IOException ignored) { }
            }
        }
    }

    // ── HTML helpers ────────────────────────────────────────────────

    private String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private void appendCard(StringBuilder html, String label, int count, String cssClass) {
        html.append("  <div class=\"card " + cssClass + "\">\n");
        html.append("    <div class=\"card-count\">" + count + "</div>\n");
        html.append("    <div class=\"card-label\">" + label + "</div>\n");
        html.append("  </div>\n");
    }

    private void appendBar(StringBuilder html, String label, int count, int total, String color) {
        double pct = total > 0 ? (count * 100.0 / total) : 0;
        String pctStr = String.format("%.1f", pct);
        html.append("    <div class=\"bar-row\">\n");
        html.append("      <span class=\"bar-label\">" + label + "</span>\n");
        html.append("      <div class=\"bar-track\">\n");
        html.append("        <div class=\"bar-fill\" style=\"width:" + pctStr
            + "%;background:" + color + ";\"></div>\n");
        html.append("      </div>\n");
        html.append("      <span class=\"bar-value\">" + count + " (" + pctStr + "%)</span>\n");
        html.append("    </div>\n");
    }

    // ── Inline CSS ─────────────────────────────────────────────────

    private void appendStyles(StringBuilder html) {
        html.append("<style>\n");
        html.append("*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }\n");
        html.append("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;\n");
        html.append("  background: #0a0a14; color: #e0e0e0; line-height: 1.6; }\n");

        // Header
        html.append(".header { background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);\n");
        html.append("  padding: 32px 40px; border-bottom: 1px solid rgba(255,255,255,0.06); }\n");
        html.append(".header-content { max-width: 1200px; margin: 0 auto; display: flex;\n");
        html.append("  justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 20px; }\n");
        html.append(".title { font-size: 28px; font-weight: 700; color: #fff; letter-spacing: -0.5px; }\n");
        html.append(".title-icon { margin-right: 8px; }\n");
        html.append(".subtitle { color: #8892b0; font-size: 14px; margin-top: 4px; }\n");
        html.append(".header-right { display: flex; gap: 24px; }\n");
        html.append(".meta-item { text-align: center; }\n");
        html.append(".meta-label { display: block; font-size: 11px; text-transform: uppercase;\n");
        html.append("  letter-spacing: 1px; color: #64748b; }\n");
        html.append(".meta-value { display: block; font-size: 16px; font-weight: 600; color: #e2e8f0; margin-top: 2px; }\n");

        // Container
        html.append(".container { max-width: 1200px; margin: 0 auto; padding: 32px 40px; }\n");

        // Risk Banner
        html.append(".risk-banner { max-width: 1200px; margin: 24px auto 0; padding: 16px 32px;\n");
        html.append("  border-radius: 12px; display: flex; align-items: center; gap: 16px;\n");
        html.append("  font-size: 18px; font-weight: 600; }\n");
        html.append(".risk-label { color: #ccc; }\n");
        html.append(".risk-critical { background: rgba(255,71,87,0.15); border: 1px solid rgba(255,71,87,0.4);\n");
        html.append("  color: #ff4757; }\n");
        html.append(".risk-high { background: rgba(255,107,107,0.12); border: 1px solid rgba(255,107,107,0.35);\n");
        html.append("  color: #ff6b6b; }\n");
        html.append(".risk-medium { background: rgba(255,165,2,0.12); border: 1px solid rgba(255,165,2,0.3);\n");
        html.append("  color: #ffa502; }\n");
        html.append(".risk-low { background: rgba(30,144,255,0.1); border: 1px solid rgba(30,144,255,0.3);\n");
        html.append("  color: #1e90ff; }\n");
        html.append(".risk-clean { background: rgba(46,213,115,0.1); border: 1px solid rgba(46,213,115,0.3);\n");
        html.append("  color: #2ed573; }\n");

        // Summary Cards
        html.append(".summary-cards { display: flex; gap: 16px; margin-bottom: 32px; flex-wrap: wrap; }\n");
        html.append(".card { flex: 1; min-width: 140px; padding: 24px; border-radius: 16px;\n");
        html.append("  backdrop-filter: blur(10px); background: rgba(26,26,46,0.85);\n");
        html.append("  border: 1px solid rgba(255,255,255,0.08); text-align: center;\n");
        html.append("  transition: transform 0.2s, box-shadow 0.2s;\n");
        html.append("  animation: fadeUp 0.6s ease-out both; }\n");
        html.append(".card:hover { transform: translateY(-4px); box-shadow: 0 8px 30px rgba(0,0,0,0.3); }\n");
        html.append(".card-count { font-size: 36px; font-weight: 800; line-height: 1; }\n");
        html.append(".card-label { font-size: 13px; text-transform: uppercase; letter-spacing: 1.5px;\n");
        html.append("  margin-top: 8px; color: #8892b0; }\n");
        html.append(".card-total .card-count { color: #e2e8f0; }\n");
        html.append(".card-total { border-left: 4px solid #e2e8f0; }\n");
        html.append(".card-critical .card-count { color: #ff4757; }\n");
        html.append(".card-critical { border-left: 4px solid #ff4757; }\n");
        html.append(".card-high .card-count { color: #ff6b6b; }\n");
        html.append(".card-high { border-left: 4px solid #ff6b6b; }\n");
        html.append(".card-medium .card-count { color: #ffa502; }\n");
        html.append(".card-medium { border-left: 4px solid #ffa502; }\n");
        html.append(".card-low .card-count { color: #1e90ff; }\n");
        html.append(".card-low { border-left: 4px solid #1e90ff; }\n");

        // Section titles
        html.append(".section-title { font-size: 20px; font-weight: 700; color: #fff;\n");
        html.append("  margin-bottom: 20px; padding-bottom: 10px;\n");
        html.append("  border-bottom: 1px solid rgba(255,255,255,0.08); }\n");

        // Chart
        html.append(".chart-section { margin-bottom: 40px; }\n");
        html.append(".bar-chart { display: flex; flex-direction: column; gap: 12px; }\n");
        html.append(".bar-row { display: flex; align-items: center; gap: 12px; }\n");
        html.append(".bar-label { width: 80px; font-size: 13px; color: #8892b0; text-align: right; }\n");
        html.append(".bar-track { flex: 1; height: 28px; background: rgba(255,255,255,0.04);\n");
        html.append("  border-radius: 14px; overflow: hidden; }\n");
        html.append(".bar-fill { height: 100%; border-radius: 14px;\n");
        html.append("  transition: width 1s ease-out;\n");
        html.append("  animation: growBar 1.2s ease-out both; min-width: 2px; }\n");
        html.append(".bar-value { width: 110px; font-size: 13px; color: #ccc; }\n");
        html.append(".no-data { color: #64748b; font-style: italic; }\n");

        // Category groups
        html.append(".category-section { margin-bottom: 40px; }\n");
        html.append(".category-group { margin-bottom: 12px; border-radius: 12px;\n");
        html.append("  background: rgba(26,26,46,0.6); border: 1px solid rgba(255,255,255,0.06);\n");
        html.append("  overflow: hidden; }\n");
        html.append(".category-header { display: flex; justify-content: space-between;\n");
        html.append("  align-items: center; padding: 16px 20px; cursor: pointer;\n");
        html.append("  font-weight: 600; font-size: 15px; color: #e2e8f0;\n");
        html.append("  list-style: none; }\n");
        html.append(".category-header::-webkit-details-marker { display: none; }\n");
        html.append(".category-header::before { content: '\\25B6'; margin-right: 10px;\n");
        html.append("  font-size: 10px; transition: transform 0.2s; display: inline-block; }\n");
        html.append("details[open] > .category-header::before { transform: rotate(90deg); }\n");
        html.append(".category-count { font-size: 12px; background: rgba(255,255,255,0.08);\n");
        html.append("  padding: 4px 12px; border-radius: 20px; color: #8892b0; }\n");
        html.append(".category-body { padding: 8px 16px 16px; }\n");

        // Finding cards
        html.append(".finding-card { padding: 16px 20px; margin-bottom: 10px; border-radius: 10px;\n");
        html.append("  background: rgba(15,15,26,0.6); border: 1px solid rgba(255,255,255,0.05);\n");
        html.append("  transition: border-color 0.2s; }\n");
        html.append(".finding-card:hover { border-color: rgba(255,255,255,0.15); }\n");
        html.append(".finding-card.sev-critical { border-left: 3px solid #ff4757; }\n");
        html.append(".finding-card.sev-high { border-left: 3px solid #ff6b6b; }\n");
        html.append(".finding-card.sev-medium { border-left: 3px solid #ffa502; }\n");
        html.append(".finding-card.sev-low { border-left: 3px solid #1e90ff; }\n");
        html.append(".finding-card.sev-info { border-left: 3px solid #a4b0be; }\n");
        html.append(".finding-header { display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }\n");
        html.append(".finding-rule { font-weight: 600; color: #e2e8f0; font-size: 14px; }\n");
        html.append(".finding-meta { font-size: 12px; color: #64748b; margin-bottom: 8px; }\n");
        html.append(".file-path { font-family: 'Cascadia Code', 'Fira Code', Consolas, monospace; }\n");
        html.append(".finding-desc { font-size: 13px; color: #94a3b8; margin-bottom: 8px; }\n");

        // Badges
        html.append(".badge { display: inline-block; padding: 3px 10px; border-radius: 6px;\n");
        html.append("  font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; }\n");
        html.append(".badge.sev-critical { background: rgba(255,71,87,0.2); color: #ff4757; }\n");
        html.append(".badge.sev-high { background: rgba(255,107,107,0.2); color: #ff6b6b; }\n");
        html.append(".badge.sev-medium { background: rgba(255,165,2,0.18); color: #ffa502; }\n");
        html.append(".badge.sev-low { background: rgba(30,144,255,0.18); color: #1e90ff; }\n");
        html.append(".badge.sev-info { background: rgba(164,176,190,0.15); color: #a4b0be; }\n");

        // Code snippet
        html.append(".code-snippet { background: #0d0d17; border: 1px solid rgba(255,255,255,0.06);\n");
        html.append("  border-radius: 8px; padding: 12px 16px; font-size: 13px;\n");
        html.append("  font-family: 'Cascadia Code', 'Fira Code', Consolas, monospace;\n");
        html.append("  color: #e06c75; overflow-x: auto; white-space: pre-wrap;\n");
        html.append("  word-wrap: break-word; margin: 8px 0; }\n");

        // Remediation
        html.append(".remediation { background: rgba(46,213,115,0.06); border: 1px solid rgba(46,213,115,0.15);\n");
        html.append("  border-radius: 8px; padding: 12px 16px; font-size: 13px; color: #7bed9f;\n");
        html.append("  margin-top: 8px; }\n");
        html.append(".remediation strong { color: #2ed573; }\n");

        // Table
        html.append(".table-section { margin-bottom: 40px; }\n");
        html.append(".filter-bar { display: flex; align-items: center; gap: 16px;\n");
        html.append("  flex-wrap: wrap; margin-bottom: 16px; }\n");
        html.append(".search-box { background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.1);\n");
        html.append("  border-radius: 8px; padding: 10px 16px; color: #e0e0e0; font-size: 14px;\n");
        html.append("  outline: none; width: 260px; transition: border-color 0.2s; }\n");
        html.append(".search-box:focus { border-color: rgba(100,200,255,0.4); }\n");
        html.append(".search-box::placeholder { color: #555; }\n");
        html.append(".filter-buttons { display: flex; gap: 6px; flex-wrap: wrap; }\n");
        html.append(".filter-btn { padding: 7px 14px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.1);\n");
        html.append("  background: rgba(255,255,255,0.04); color: #aaa; cursor: pointer;\n");
        html.append("  font-size: 12px; font-weight: 600; transition: all 0.2s; }\n");
        html.append(".filter-btn:hover { background: rgba(255,255,255,0.08); }\n");
        html.append(".filter-btn.active { background: rgba(100,200,255,0.15); border-color: rgba(100,200,255,0.3);\n");
        html.append("  color: #7ec8e3; }\n");
        html.append(".visible-count { font-size: 13px; color: #64748b; margin-left: auto; }\n");
        html.append(".table-wrapper { overflow-x: auto; }\n");
        html.append(".findings-table { width: 100%; border-collapse: collapse; }\n");
        html.append(".findings-table th { text-align: left; padding: 12px 14px; font-size: 12px;\n");
        html.append("  text-transform: uppercase; letter-spacing: 1px; color: #64748b;\n");
        html.append("  border-bottom: 1px solid rgba(255,255,255,0.08); }\n");
        html.append(".findings-table td { padding: 12px 14px; font-size: 14px;\n");
        html.append("  border-bottom: 1px solid rgba(255,255,255,0.04); }\n");
        html.append(".finding-row { cursor: pointer; transition: background 0.15s; }\n");
        html.append(".finding-row:hover { background: rgba(255,255,255,0.03); }\n");
        html.append(".detail-row td { padding: 0; }\n");
        html.append(".detail-content { padding: 16px 20px; background: rgba(15,15,26,0.5);\n");
        html.append("  border-left: 3px solid #3a3a5c; }\n");
        html.append(".detail-file { font-size: 12px; color: #64748b; margin-bottom: 8px;\n");
        html.append("  font-family: 'Cascadia Code', 'Fira Code', Consolas, monospace; }\n");
        html.append("td.mono, .mono { font-family: 'Cascadia Code', 'Fira Code', Consolas, monospace; font-size: 13px; }\n");

        // Footer
        html.append(".footer { text-align: center; padding: 32px 40px; color: #4a4a6a;\n");
        html.append("  border-top: 1px solid rgba(255,255,255,0.04); font-size: 13px; }\n");
        html.append(".footer strong { color: #6a6a9a; }\n");
        html.append(".footer-sub { font-size: 11px; margin-top: 4px; }\n");

        // Animations
        html.append("@keyframes fadeUp { from { opacity: 0; transform: translateY(20px); }\n");
        html.append("  to { opacity: 1; transform: translateY(0); } }\n");
        html.append("@keyframes growBar { from { width: 0; } }\n");
        html.append(".card:nth-child(1) { animation-delay: 0.05s; }\n");
        html.append(".card:nth-child(2) { animation-delay: 0.1s; }\n");
        html.append(".card:nth-child(3) { animation-delay: 0.15s; }\n");
        html.append(".card:nth-child(4) { animation-delay: 0.2s; }\n");
        html.append(".card:nth-child(5) { animation-delay: 0.25s; }\n");

        // Responsive
        html.append("@media (max-width: 768px) {\n");
        html.append("  .header-content { flex-direction: column; align-items: flex-start; }\n");
        html.append("  .header-right { flex-wrap: wrap; }\n");
        html.append("  .container { padding: 20px; }\n");
        html.append("  .summary-cards { flex-direction: column; }\n");
        html.append("  .search-box { width: 100%; }\n");
        html.append("}\n");

        html.append("</style>\n");
    }

    // ── Inline JavaScript (ES3-compatible) ─────────────────────────

    private void appendScript(StringBuilder html) {
        html.append("<script>\n");
        html.append("var currentFilter = 'all';\n");
        html.append("function toggleDetail(row) {\n");
        html.append("  var next = row.nextElementSibling;\n");
        html.append("  if (!next) return;\n");
        html.append("  if (next.style.display === 'none' || next.style.display === '') {\n");
        html.append("    next.style.display = 'table-row';\n");
        html.append("  } else {\n");
        html.append("    next.style.display = 'none';\n");
        html.append("  }\n");
        html.append("}\n");
        html.append("function toggleFilter(btn, severity) {\n");
        html.append("  var buttons = document.getElementsByClassName('filter-btn');\n");
        html.append("  for (var i = 0; i < buttons.length; i++) {\n");
        html.append("    buttons[i].className = buttons[i].className.replace(' active', '');\n");
        html.append("  }\n");
        html.append("  btn.className += ' active';\n");
        html.append("  currentFilter = severity;\n");
        html.append("  filterTable();\n");
        html.append("}\n");
        html.append("function filterTable() {\n");
        html.append("  var search = document.getElementById('searchBox').value.toLowerCase();\n");
        html.append("  var rows = document.getElementsByClassName('finding-row');\n");
        html.append("  var details = document.getElementsByClassName('detail-row');\n");
        html.append("  var visible = 0;\n");
        html.append("  for (var i = 0; i < rows.length; i++) {\n");
        html.append("    var row = rows[i];\n");
        html.append("    var sev = row.getAttribute('data-severity');\n");
        html.append("    var text = row.innerText ? row.innerText.toLowerCase() : row.textContent.toLowerCase();\n");
        html.append("    var matchSev = (currentFilter === 'all' || sev === currentFilter);\n");
        html.append("    var matchSearch = (search === '' || text.indexOf(search) !== -1);\n");
        html.append("    var show = matchSev && matchSearch;\n");
        html.append("    row.style.display = show ? '' : 'none';\n");
        html.append("    if (details[i]) details[i].style.display = 'none';\n");
        html.append("    if (show) visible++;\n");
        html.append("  }\n");
        html.append("  var countEl = document.getElementById('visibleCount');\n");
        html.append("  if (countEl) countEl.innerText = visible + ' finding' + (visible !== 1 ? 's' : '');\n");
        html.append("}\n");
        html.append("</script>\n");
    }
}
