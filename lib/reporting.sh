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

    cat > "$output_file" << 'HTMLEOF'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ULTH Incident Response Report</title>
    <style>
        * { margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }
        .container {
            max-width: 1000px;
            margin: 20px auto;
            padding: 20px;
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        header {
            border-bottom: 3px solid #d32f2f;
            margin-bottom: 30px;
            padding-bottom: 20px;
        }
        h1 { color: #d32f2f; font-size: 2em; }
        h2 {
            color: #1976d2;
            border-left: 4px solid #1976d2;
            padding-left: 15px;
            margin-top: 30px;
            margin-bottom: 15px;
        }
        h3 { color: #424242; margin-top: 15px; margin-bottom: 10px; }
        
        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        .summary-card {
            background: #f5f5f5;
            padding: 15px;
            border-radius: 5px;
            text-align: center;
            border-left: 4px solid #1976d2;
        }
        .summary-card.critical { border-color: #d32f2f; }
        .summary-card.high { border-color: #f57c00; }
        .summary-card.medium { border-color: #fbc02d; }
        .summary-card h3 { margin: 0 0 5px 0; font-size: 24px; }
        .summary-card p { color: #666; font-size: 12px; }
        
        .findings {
            margin-top: 30px;
        }
        .finding {
            background: #fafafa;
            border-left: 4px solid #1976d2;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }
        .finding.critical { border-color: #d32f2f; }
        .finding.high { border-color: #f57c00; }
        .finding.medium { border-color: #fbc02d; }
        .finding.low { border-color: #388e3c; }
        
        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        .severity-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 12px;
            color: white;
        }
        .severity-badge.critical { background: #d32f2f; }
        .severity-badge.high { background: #f57c00; }
        .severity-badge.medium { background: #fbc02d; color: #000; }
        .severity-badge.low { background: #388e3c; }
        
        .finding-detail {
            margin: 10px 0;
            padding: 8px;
            background: white;
            border-radius: 3px;
        }
        .finding-detail label {
            font-weight: bold;
            color: #1976d2;
            display: inline-block;
            min-width: 120px;
        }
        
        .recommendations {
            background: #e3f2fd;
            border-left: 4px solid #1976d2;
            padding: 15px;
            margin: 20px 0;
            border-radius: 4px;
        }
        
        footer {
            border-top: 1px solid #ddd;
            margin-top: 40px;
            padding-top: 20px;
            text-align: center;
            color: #999;
            font-size: 12px;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>ULTH - Universal Linux Threat Hunter</h1>
            <p>Incident Response and IOC Scanner Report</p>
        </header>

        <section class="summary">
            <div class="summary-card critical">
                <h3>CRITICAL</h3>
                <p id="critical_count">0</p>
            </div>
            <div class="summary-card high">
                <h3>HIGH</h3>
                <p id="high_count">0</p>
            </div>
            <div class="summary-card medium">
                <h3>MEDIUM</h3>
                <p id="medium_count">0</p>
            </div>
            <div class="summary-card low">
                <h3>LOW</h3>
                <p id="low_count">0</p>
            </div>
        </section>

        <h2>Executive Summary</h2>
        <div class="finding-detail">
            <label>Total Findings:</label> <span id="total_count">0</span>
        </div>
        <div class="finding-detail">
            <label>Hostname:</label> <span id="hostname">Unknown</span>
        </div>
        <div class="finding-detail">
            <label>Scan Date:</label> <span id="scan_date">-</span>
        </div>

        <h2>Findings</h2>
        <div class="findings" id="findings_container">
            <p>Loading findings...</p>
        </div>

        <div class="recommendations">
            <h2>Recommendations</h2>
            <ul id="recommendations_list">
                <li>Review all findings in detail</li>
                <li>Correlate findings with security logs</li>
                <li>Perform memory analysis on suspicious processes</li>
                <li>Check related systems</li>
            </ul>
        </div>

        <footer>
            <p>ULTH Report Generator v2.0 | For DFIR and Incident Response</p>
            <p>Report generated: <span id="report_date"></span></p>
        </footer>
    </div>

    <script>
        document.getElementById('report_date').textContent = new Date().toLocaleString();
    </script>
</body>
</html>
HTMLEOF

    info "HTML report template: $output_file"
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
