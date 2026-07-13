#!/usr/bin/env bash
# ==============================================================================
# ULTH Reporting Module
# ==============================================================================
# Generates reports in multiple formats with evidence and recommendations

# ==============================================================================
# REPORT DATA STRUCTURES
# ==============================================================================

declare -gA REPORT_STATS

# ==============================================================================
# FINDINGS DATABASE PROCESSING
# ==============================================================================

read_findings() {
    if [[ ! -f "${ULTH_FINDINGS_DB}" ]]; then
        return 1
    fi

    while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
        # Process each finding
        echo "Finding: $title"
    done < "${ULTH_FINDINGS_DB}"
}

# ==============================================================================
# TEXT REPORT GENERATION
# ==============================================================================

generate_text_report() {
    local output_file="${ULTH_TEXT_REPORT}"

    {
        echo "================================================================================"
        echo "ULTH - Universal Linux Threat Hunter"
        echo "Incident Response Report"
        echo "================================================================================"
        echo ""
        echo "Scan Date: $(date)"
        echo "Hostname: $(hostname 2>/dev/null || echo 'unknown')"
        echo "Kernel: $(uname -r 2>/dev/null || echo 'unknown')"
        echo ""
        echo "================================================================================"
        echo "EXECUTIVE SUMMARY"
        echo "================================================================================"
        echo ""
        echo "Total Findings:        $ULTH_FINDING_COUNT"
        echo "  Critical:            $ULTH_CRITICAL_COUNT"
        echo "  High:                $ULTH_HIGH_COUNT"
        echo "  Medium:              $ULTH_MEDIUM_COUNT"
        echo "  Low:                 $ULTH_LOW_COUNT"
        echo "  Informational:       $ULTH_INFO_COUNT"
        echo ""
        echo "Scan Duration:         ${ULTH_SCAN_DURATION}s"
        echo ""

        # Risk assessment
        local risk_level="Safe"
        if [[ $ULTH_CRITICAL_COUNT -gt 0 ]]; then
            risk_level="COMPROMISED - Immediate action required"
        elif [[ $ULTH_HIGH_COUNT -gt 2 ]]; then
            risk_level="LIKELY COMPROMISED - Urgent investigation needed"
        elif [[ $ULTH_HIGH_COUNT -gt 0 ]]; then
            risk_level="SUSPICIOUS - Investigation recommended"
        fi

        echo "System Risk Assessment: $risk_level"
        echo ""

        echo "================================================================================"
        echo "FINDINGS DETAIL"
        echo "================================================================================"
        echo ""

        if [[ ! -f "${ULTH_FINDINGS_DB}" || ! -s "${ULTH_FINDINGS_DB}" ]]; then
            echo "No findings detected."
        else
            local finding_num=0
            while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
                ((finding_num++)) || true

                echo "Finding #$finding_num"
                echo "─────────────────────────────────────────────────────────────────────────"
                echo "Title:          $title"
                echo "Severity:       $severity"
                echo "Confidence:     $confidence"
                echo "Category:       $category"
                echo "Timestamp:      $timestamp"
                if [[ -n "$description" ]]; then
                    echo "Description:    $description"
                fi
                if [[ -n "$evidence" ]]; then
                    echo "Evidence:       $evidence"
                fi
                if [[ -n "$recommendation" ]]; then
                    echo "Recommendation: $recommendation"
                fi
                if [[ -n "$mitre" ]]; then
                    echo "MITRE ATT&CK:   $mitre"
                fi
                echo ""
            done < "${ULTH_FINDINGS_DB}"
        fi

        echo "================================================================================"
        echo "RECOMMENDATIONS"
        echo "================================================================================"
        echo ""

        if [[ $ULTH_CRITICAL_COUNT -gt 0 ]]; then
            echo "IMMEDIATE ACTIONS:"
            echo "1. Isolate affected system from network if possible"
            echo "2. Begin forensic image capture"
            echo "3. Collect volatile evidence (memory, network connections)"
            echo "4. Enable enhanced logging"
            echo ""
        fi

        if [[ $ULTH_HIGH_COUNT -gt 0 ]]; then
            echo "URGENT INVESTIGATION:"
            echo "1. Review detailed findings for patterns"
            echo "2. Correlate with security logs and network traffic"
            echo "3. Check for lateral movement indicators"
            echo "4. Review recent user activity and privilege changes"
            echo ""
        fi

        echo "GENERAL RECOMMENDATIONS:"
        echo "1. Review all findings in detail"
        echo "2. Cross-reference with your threat intelligence"
        echo "3. Perform memory analysis on suspicious processes"
        echo "4. Check related systems for similar indicators"
        echo "5. Enable comprehensive logging going forward"
        echo ""

        echo "================================================================================"
        echo "REPORT GENERATED"
        echo "================================================================================"
        echo "Generated: $(date)"
        echo "Version: 2.0.0"
        echo ""

    } > "$output_file"

    info "Text report: $output_file"
}

# ==============================================================================
# JSON REPORT GENERATION
# ==============================================================================

generate_json_report() {
    local output_file="${ULTH_JSON_REPORT}"

    {
        echo "{"
        echo '  "metadata": {'
        echo '    "version": "2.0.0",'
        echo '    "format": "ULTH Scan Report",'
        echo "    \"timestamp\": \"$(date -Iseconds)\","
        echo "    \"hostname\": \"$(hostname 2>/dev/null || echo 'unknown')\","
        echo "    \"kernel\": \"$(uname -r 2>/dev/null || echo 'unknown')\","
        echo "    \"duration_seconds\": $ULTH_SCAN_DURATION"
        echo "  },"
        echo "  \"summary\": {"
        echo "    \"total_findings\": $ULTH_FINDING_COUNT,"
        echo "    \"critical\": $ULTH_CRITICAL_COUNT,"
        echo "    \"high\": $ULTH_HIGH_COUNT,"
        echo "    \"medium\": $ULTH_MEDIUM_COUNT,"
        echo "    \"low\": $ULTH_LOW_COUNT,"
        echo "    \"info\": $ULTH_INFO_COUNT"
        echo "  },"
        echo "  \"findings\": ["

        if [[ -f "${ULTH_FINDINGS_DB}" && -s "${ULTH_FINDINGS_DB}" ]]; then
            local first_finding=true
            while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
                if [[ "$first_finding" == "false" ]]; then
                    echo ","
                fi
                first_finding="false"

                echo -n "    {"
                echo -n "\"timestamp\": \"$timestamp\", "
                echo -n "\"severity\": \"$severity\", "
                echo -n "\"confidence\": \"$confidence\", "
                echo -n "\"category\": \"$category\", "
                echo -n "\"title\": \"${title//\\/\\\\}\", "
                echo -n "\"description\": \"${description//\\/\\\\}\", "
                echo -n "\"evidence\": \"${evidence//\\/\\\\}\", "
                echo -n "\"recommendation\": \"${recommendation//\\/\\\\}\", "
                echo -n "\"mitre_attack\": \"$mitre\""
                echo -n "}"

            done < "${ULTH_FINDINGS_DB}"
        fi

        echo ""
        echo "  ]"
        echo "}"

    } > "$output_file"

    info "JSON report: $output_file"
}

# ==============================================================================
# HTML REPORT GENERATION
# ==============================================================================

generate_html_report() {
    local output_file="${ULTH_HTML_REPORT}"
    local hostname_val
    hostname_val="$(hostname 2>/dev/null || echo 'unknown')"
    local scan_date
    scan_date="$(date '+%Y-%m-%d %H:%M:%S')"

    {
        echo "<!DOCTYPE html>"
        echo "<html lang=\"en\">"
        echo "<head>"
        echo "    <meta charset=\"UTF-8\">"
        echo "    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
        echo "    <title>ULTH Incident Response Report</title>"
        echo "    <style>"
        echo "        * { margin: 0; padding: 0; }"
        echo "        body {"
        echo "            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;"
        echo "            line-height: 1.6;"
        echo "            color: #333;"
        echo "            background: #f5f5f5;"
        echo "        }"
        echo "        .container {"
        echo "            max-width: 1000px;"
        echo "            margin: 20px auto;"
        echo "            padding: 20px;"
        echo "            background: white;"
        echo "            border-radius: 8px;"
        echo "            box-shadow: 0 2px 4px rgba(0,0,0,0.1);"
        echo "        }"
        echo "        header {"
        echo "            border-bottom: 3px solid #d32f2f;"
        echo "            margin-bottom: 30px;"
        echo "            padding-bottom: 20px;"
        echo "        }"
        echo "        h1 { color: #d32f2f; font-size: 2em; }"
        echo "        h2 {"
        echo "            color: #1976d2;"
        echo "            border-left: 4px solid #1976d2;"
        echo "            padding-left: 15px;"
        echo "            margin-top: 30px;"
        echo "            margin-bottom: 15px;"
        echo "        }"
        echo "        h3 { color: #424242; margin-top: 15px; margin-bottom: 10px; }"
        echo "        .summary {"
        echo "            display: grid;"
        echo "            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));"
        echo "            gap: 15px;"
        echo "            margin: 20px 0;"
        echo "        }"
        echo "        .summary-card {"
        echo "            background: #f5f5f5;"
        echo "            padding: 15px;"
        echo "            border-radius: 5px;"
        echo "            text-align: center;"
        echo "            border-left: 4px solid #1976d2;"
        echo "        }"
        echo "        .summary-card.critical { border-color: #d32f2f; }"
        echo "        .summary-card.high { border-color: #f57c00; }"
        echo "        .summary-card.medium { border-color: #fbc02d; }"
        echo "        .summary-card h3 { margin: 0 0 5px 0; font-size: 24px; }"
        echo "        .summary-card p { color: #666; font-size: 12px; }"
        echo "        .findings { margin-top: 30px; }"
        echo "        .finding {"
        echo "            background: #fafafa;"
        echo "            border-left: 4px solid #1976d2;"
        echo "            padding: 15px;"
        echo "            margin: 15px 0;"
        echo "            border-radius: 4px;"
        echo "        }"
        echo "        .finding.critical { border-color: #d32f2f; }"
        echo "        .finding.high { border-color: #f57c00; }"
        echo "        .finding.medium { border-color: #fbc02d; }"
        echo "        .finding.low { border-color: #388e3c; }"
        echo "        .severity-badge {"
        echo "            display: inline-block;"
        echo "            padding: 4px 12px;"
        echo "            border-radius: 20px;"
        echo "            font-weight: bold;"
        echo "            font-size: 12px;"
        echo "            color: white;"
        echo "        }"
        echo "        .severity-badge.critical { background: #d32f2f; }"
        echo "        .severity-badge.high { background: #f57c00; }"
        echo "        .severity-badge.medium { background: #fbc02d; color: #000; }"
        echo "        .severity-badge.low { background: #388e3c; }"
        echo "        .finding-detail {"
        echo "            margin: 8px 0;"
        echo "            padding: 6px;"
        echo "            background: white;"
        echo "            border-radius: 3px;"
        echo "        }"
        echo "        .finding-detail label {"
        echo "            font-weight: bold;"
        echo "            color: #1976d2;"
        echo "            display: inline-block;"
        echo "            min-width: 120px;"
        echo "        }"
        echo "        .recommendations {"
        echo "            background: #e3f2fd;"
        echo "            border-left: 4px solid #1976d2;"
        echo "            padding: 15px;"
        echo "            margin: 20px 0;"
        echo "            border-radius: 4px;"
        echo "        }"
        echo "        footer {"
        echo "            border-top: 1px solid #ddd;"
        echo "            margin-top: 40px;"
        echo "            padding-top: 20px;"
        echo "            text-align: center;"
        echo "            color: #999;"
        echo "            font-size: 12px;"
        echo "        }"
        echo "    </style>"
        echo "</head>"
        echo "<body>"
        echo "    <div class=\"container\">"
        echo "        <header>"
        echo "            <h1>ULTH - Universal Linux Threat Hunter</h1>"
        echo "            <p>Incident Response and IOC Scanner Report</p>"
        echo "        </header>"
        echo "        <section class=\"summary\">"
        echo "            <div class=\"summary-card critical\"><h3>CRITICAL</h3><p>${ULTH_CRITICAL_COUNT}</p></div>"
        echo "            <div class=\"summary-card high\"><h3>HIGH</h3><p>${ULTH_HIGH_COUNT}</p></div>"
        echo "            <div class=\"summary-card medium\"><h3>MEDIUM</h3><p>${ULTH_MEDIUM_COUNT}</p></div>"
        echo "            <div class=\"summary-card low\"><h3>LOW</h3><p>${ULTH_LOW_COUNT}</p></div>"
        echo "        </section>"
        echo "        <h2>Executive Summary</h2>"
        echo "        <div class=\"finding-detail\"><label>Total Findings:</label> ${ULTH_FINDING_COUNT}</div>"
        echo "        <div class=\"finding-detail\"><label>Hostname:</label> ${hostname_val}</div>"
        echo "        <div class=\"finding-detail\"><label>Scan Date:</label> ${scan_date}</div>"
        echo "        <h2>Findings</h2>"
        echo "        <div class=\"findings\">"
        
        if [[ -f "${ULTH_FINDINGS_DB}" && -s "${ULTH_FINDINGS_DB}" ]]; then
            local finding_num=0
            while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
                ((finding_num++)) || true
                local sev_lower
                sev_lower="$(echo "$severity" | tr '[:upper:]' '[:lower:]')"
                echo "            <div class=\"finding ${sev_lower}\">"
                echo "                <div style=\"display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;\">"
                echo "                    <h3>${title}</h3>"
                echo "                    <span class=\"severity-badge ${sev_lower}\">${severity}</span>"
                echo "                </div>"
                echo "                <div class=\"finding-detail\"><label>Confidence:</label> ${confidence}</div>"
                echo "                <div class=\"finding-detail\"><label>Category:</label> ${category}</div>"
                echo "                <div class=\"finding-detail\"><label>Timestamp:</label> ${timestamp}</div>"
                [[ -n "$description" ]] && echo "                <div class=\"finding-detail\"><label>Description:</label> ${description}</div>"
                [[ -n "$evidence" ]] && echo "                <div class=\"finding-detail\"><label>Evidence:</label> ${evidence}</div>"
                [[ -n "$mitre" ]] && echo "                <div class=\"finding-detail\"><label>MITRE ATT&CK:</label> ${mitre}</div>"
                [[ -n "$recommendation" ]] && echo "                <div class=\"finding-detail\"><label>Recommendation:</label> ${recommendation}</div>"
                echo "            </div>"
            done < "${ULTH_FINDINGS_DB}"
        else
            echo "            <p style=\"color: #666; font-style: italic;\">No findings detected in this scan.</p>"
        fi
        
        echo "        </div>"
        echo "        <div class=\"recommendations\">"
        echo "            <h2>Recommendations</h2>"
        echo "            <ul>"
        echo "                <li>Review all findings in detail</li>"
        echo "                <li>Correlate findings with security logs</li>"
        echo "                <li>Perform memory analysis on suspicious processes</li>"
        echo "                <li>Check related systems for similar indicators</li>"
        echo "            </ul>"
        echo "        </div>"
        echo "        <footer>"
        echo "            <p>ULTH Report Generator v2.0 | For DFIR and Incident Response</p>"
        echo "            <p>Report generated: ${scan_date}</p>"
        echo "        </footer>"
        echo "    </div>"
        echo "</body>"
        echo "</html>"

    } > "$output_file"

    info "HTML report: $output_file"
}

# ==============================================================================
# MARKDOWN REPORT GENERATION
# ==============================================================================

generate_markdown_report() {
    local output_file="${ULTH_MARKDOWN_REPORT}"

    {
        echo "# ULTH Incident Response Report"
        echo ""
        echo "**Generated**: $(date)"
        echo ""
        echo "**System**: $(hostname 2>/dev/null || echo 'unknown')"
        echo ""
        echo "**Kernel**: $(uname -r 2>/dev/null || echo 'unknown')"
        echo ""
        echo "## Summary"
        echo ""
        echo "| Metric | Count |"
        echo "|--------|-------|"
        echo "| Total Findings | $ULTH_FINDING_COUNT |"
        echo "| Critical | $ULTH_CRITICAL_COUNT |"
        echo "| High | $ULTH_HIGH_COUNT |"
        echo "| Medium | $ULTH_MEDIUM_COUNT |"
        echo "| Low | $ULTH_LOW_COUNT |"
        echo "| Informational | $ULTH_INFO_COUNT |"
        echo "| Duration | ${ULTH_SCAN_DURATION}s |"
        echo ""
        echo "## Findings"
        echo ""

        if [[ -f "${ULTH_FINDINGS_DB}" && -s "${ULTH_FINDINGS_DB}" ]]; then
            local finding_num=0
            while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
                ((finding_num++)) || true
                echo "### Finding $finding_num: $title"
                echo ""
                echo "- **Severity**: \`$severity\`"
                echo "- **Confidence**: \`$confidence\`"
                echo "- **Category**: \`$category\`"
                echo "- **Timestamp**: $timestamp"
                if [[ -n "$description" ]]; then
                    echo "- **Description**: $description"
                fi
                if [[ -n "$evidence" ]]; then
                    echo "- **Evidence**: $evidence"
                fi
                if [[ -n "$mitre" ]]; then
                    echo "- **MITRE ATT&CK**: [$mitre](https://attack.mitre.org/)"
                fi
                if [[ -n "$recommendation" ]]; then
                    echo ""
                    echo "**Recommended Actions**:"
                    echo ""
                    echo "$recommendation" | sed 's/^/- /'
                fi
                echo ""
            done < "${ULTH_FINDINGS_DB}"
        else
            echo "No findings detected in this scan."
            echo ""
        fi

        echo "## Risk Assessment"
        echo ""
        local risk_level="Safe"
        if [[ $ULTH_CRITICAL_COUNT -gt 0 ]]; then
            risk_level="🔴 **COMPROMISED** - Immediate action required"
        elif [[ $ULTH_HIGH_COUNT -gt 2 ]]; then
            risk_level="🟠 **LIKELY COMPROMISED** - Urgent investigation needed"
        elif [[ $ULTH_HIGH_COUNT -gt 0 ]]; then
            risk_level="🟡 **SUSPICIOUS** - Investigation recommended"
        else
            risk_level="🟢 **SAFE** - No major threats detected"
        fi
        echo "System Risk: $risk_level"
        echo ""

    } > "$output_file"

    info "Markdown report: $output_file"
}

# ==============================================================================
# MAIN REPORTING ORCHESTRATION
# ==============================================================================

generate_all_reports() {
    section_header "Generating Reports"

    generate_text_report
    generate_json_report
    generate_html_report
    generate_markdown_report

    success "All reports generated"
}

# Export functions
export -f read_findings
export -f generate_text_report generate_json_report
export -f generate_html_report generate_markdown_report
export -f generate_all_reports
