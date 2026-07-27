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
    echo "    \"scan_duration_seconds\": ${ULTH_SCAN_DURATION},"
    echo "    \"findings\": {"
    echo "      \"total\": ${ULTH_FINDING_COUNT},"
    echo "      \"by_severity\": {"
    echo "        \"CRITICAL\": ${ULTH_CRITICAL_COUNT},"
    echo "        \"HIGH\": ${ULTH_HIGH_COUNT},"
    echo "        \"MEDIUM\": ${ULTH_MEDIUM_COUNT},"
    echo "        \"LOW\": ${ULTH_LOW_COUNT},"
    echo "        \"INFO\": ${ULTH_INFO_COUNT}"
    echo "      }"
    echo "    }"
    echo "  },"
    echo '  "findings": ['
    if [[ -f "${ULTH_FINDINGS_DB}" && -s "${ULTH_FINDINGS_DB}" ]]; then
      local first=1
      while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
        [[ -z "${severity}" ]] && continue
        if [[ "${first}" -eq 1 ]]; then
          first=0
        else
          echo ","
        fi
        # Escape fields for JSON
        local json_title json_desc json_evid json_rec json_mitre
        json_title="$(printf '%s' "$title" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
        json_desc="$(printf '%s' "$description" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
        json_evid="$(printf '%s' "$evidence" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
        json_rec="$(printf '%s' "$recommendation" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
        json_mitre="$(printf '%s' "$mitre" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
        cat <<EOF
    {
      "timestamp": "${timestamp}",
      "severity": "${severity}",
      "confidence": "${confidence}",
      "category": "${category}",
      "title": "${json_title}",
      "description": "${json_desc}",
      "evidence": "${json_evid}",
      "recommendation": "${json_rec}",
      "mitre_attack": "${json_mitre}"
    }
EOF
      done < "${ULTH_FINDINGS_DB}"
    fi
    echo ""
    echo '  ]'
    echo "}"
  } > "$output_file"
  info "JSON report: $output_file"
}
# ==============================================================================
# MARKDOWN REPORT GENERATION
# ==============================================================================
generate_markdown_report() {
  local output_file="${ULTH_MARKDOWN_REPORT}"
  {
    echo "# ULTH - Universal Linux Threat Hunter Report"
    echo ""
    echo "- **Hostname:** $(hostname 2>/dev/null || echo 'unknown')"
    echo "- **Kernel:** $(uname -r 2>/dev/null || echo 'unknown')"
    echo "- **Scan Duration:** ${ULTH_SCAN_DURATION}s"
    echo "- **Date:** $(date)"
    echo ""
    echo "## Executive Summary"
    echo ""
    echo "| Severity   | Count |"
    echo "|-----------|-------|"
    echo "| CRITICAL  | ${ULTH_CRITICAL_COUNT} |"
    echo "| HIGH      | ${ULTH_HIGH_COUNT} |"
    echo "| MEDIUM    | ${ULTH_MEDIUM_COUNT} |"
    echo "| LOW       | ${ULTH_LOW_COUNT} |"
    echo "| INFO      | ${ULTH_INFO_COUNT} |"
    echo "| **Total** | **${ULTH_FINDING_COUNT}** |"
    echo ""
    if [[ $ULTH_CRITICAL_COUNT -gt 0 ]]; then
      echo "- Risk Assessment: **COMPROMISED - Immediate action required**"
    elif [[ $ULTH_HIGH_COUNT -gt 2 ]]; then
      echo "- Risk Assessment: **LIKELY COMPROMISED - Urgent investigation needed**"
    elif [[ $ULTH_HIGH_COUNT -gt 0 ]]; then
      echo "- Risk Assessment: **SUSPICIOUS - Investigation recommended**"
    else
      echo "- Risk Assessment: **Safe**"
    fi
    echo ""
    echo "## Findings"
    echo ""
    if [[ ! -f "${ULTH_FINDINGS_DB}" || ! -s "${ULTH_FINDINGS_DB}" ]]; then
      echo "No findings detected."
    else
      local finding_num=0
      while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
        ((finding_num++)) || true
        echo "### #${finding_num} - ${title}"
        echo ""
        echo "- **Severity:** ${severity}"
        echo "- **Confidence:** ${confidence}"
        echo "- **Category:** ${category}"
        echo "- **Timestamp:** ${timestamp}"
        if [[ -n "$description" ]]; then
          echo "- **Description:** ${description}"
        fi
        if [[ -n "$evidence" ]]; then
          echo "- **Evidence:** ${evidence}"
        fi
        if [[ -n "$recommendation" ]]; then
          echo "- **Recommendation:** ${recommendation}"
        fi
        if [[ -n "$mitre" ]]; then
          echo "- **MITRE ATT&CK:** ${mitre}"
        fi
        echo ""
      done < "${ULTH_FINDINGS_DB}"
    fi
    echo "## Recommendations"
    echo ""
    if [[ $ULTH_CRITICAL_COUNT -gt 0 ]]; then
      echo "- **Immediate Actions:**"
      echo "  - Isolate affected system from network"
      echo "  - Capture volatile evidence (memory, network connections)"
      echo "  - Do not reboot before evidence collection"
    fi
    if [[ $ULTH_HIGH_COUNT -gt 0 ]]; then
      echo "- **Urgent Investigation:**"
      echo "  - Review findings for patterns"
      echo "  - Correlate with logs and network traffic"
      echo "  - Check for lateral movement"
    fi
    echo "- **General:**"
    echo "  - Review all findings in detail"
    echo "  - Cross-reference with threat intelligence"
    echo "  - Perform memory analysis on suspicious processes"
    echo "  - Check related systems for similar indicators"
    echo ""
    echo "---"
    echo "_Generated by ULTH v2.0.0_"
    echo ""
  } > "$output_file"
  info "Markdown report: $output_file"
}
# ==============================================================================
# HTML REPORT GENERATION
# ==============================================================================
generate_html_report() {
  local output_file="${ULTH_HTML_REPORT}"
  {
    echo "<!DOCTYPE html>"
    echo "<html><head><title>ULTH Scan Report</title>"
    echo "<style>"
    echo "body{font-family:Arial,sans-serif;margin:2em;background:#f5f5f5;}"
    echo "h1{color:#1a1a2e;border-bottom:2px solid #1a1a2e;padding-bottom:0.25em;}"
    echo "table{border-collapse:collapse;width:100%;margin:1em 0;}"
    echo "th,td{border:1px solid #ccc;padding:0.4em 0.6em;text-align:left;}"
    echo "th{background:#1a1a2e;color:#fff;}"
    echo "tr:nth-child(even){background:#f9f9f9;}"
    echo ".CRITICAL{color:#dc3545;font-weight:bold;}"
    echo ".HIGH{color:#dc3545;}"
    echo ".MEDIUM{color:#fd7e14;}"
    echo ".LOW{color:#28a745;}"
    echo ".INFO{color:#17a2b8;}"
    echo ".meta{color:#6c757d;font-size:0.9em;}"
    echo "</style></head><body>"
    echo "<h1>ULTH - Universal Linux Threat Hunter</h1>"
    echo "<p class='meta'>Generated: $(date)</p>"
    echo "<h2>Summary</h2>"
    echo "<table>"
    echo "<tr><th>Severity</th><th>Count</th></tr>"
    echo "<tr><td>CRITICAL</td><td>${ULTH_CRITICAL_COUNT}</td></tr>"
    echo "<tr><td>HIGH</td><td>${ULTH_HIGH_COUNT}</td></tr>"
    echo "<tr><td>MEDIUM</td><td>${ULTH_MEDIUM_COUNT}</td></tr>"
    echo "<tr><td>LOW</td><td>${ULTH_LOW_COUNT}</td></tr>"
    echo "<tr><td>INFO</td><td>${ULTH_INFO_COUNT}</td></tr>"
    echo "<tr><th>Total</th><th>${ULTH_FINDING_COUNT}</th></tr>"
    echo "</table>"
    if [[ $ULTH_CRITICAL_COUNT -gt 0 ]]; then
      echo "<p><b>System Risk:</b> <span class='CRITICAL'>COMPROMISED - Immediate action required</span></p>"
    elif [[ $ULTH_HIGH_COUNT -gt 2 ]]; then
      echo "<p><b>System Risk:</b> <span class='HIGH'>LIKELY COMPROMISED</span></p>"
    elif [[ $ULTH_HIGH_COUNT -gt 0 ]]; then
      echo "<p><b>System Risk:</b> <span class='HIGH'>SUSPICIOUS</span></p>"
    else
      echo "<p><b>System Risk:</b> <span class='LOW'>Safe</span></p>"
    fi
    echo "<h2>Findings</h2>"
    if [[ ! -f "${ULTH_FINDINGS_DB}" || ! -s "${ULTH_FINDINGS_DB}" ]]; then
      echo "<p>No findings detected.</p>"
    else
      echo "<table>"
      echo "<tr><th>#</th><th>Severity</th><th>Confidence</th><th>Category</th><th>Title</th><th>Timestamp</th></tr>"
      local finding_num=0
      while IFS=$'\t' read -r timestamp severity confidence category title description evidence recommendation mitre; do
        ((finding_num++)) || true
        local sev_class="${severity}"
        echo "<tr><td>${finding_num}</td><td class='${sev_class}'>${severity}</td><td>${confidence}</td><td>${category}</td><td>${title}</td><td>${timestamp}</td></tr>"
      done < "${ULTH_FINDINGS_DB}"
      echo "</table>"
    fi
    echo "<h2>Recommendations</h2>"
    echo "<ul>"
    if [[ $ULTH_CRITICAL_COUNT -gt 0 ]]; then
      echo "<li><b>Immediate Actions:</b></li>"
      echo "<li>Isolate system from network</li>"
      echo "<li>Capture volatile evidence (memory, network connections)</li>"
      echo "<li>Do not reboot before evidence collection</li>"
    fi
    if [[ $ULTH_HIGH_COUNT -gt 0 ]]; then
      echo "<li><b>Urgent Investigation:</b></li>"
      echo "<li>Review findings for patterns</li>"
      echo "<li>Correlate with logs and network traffic</li>"
      echo "<li>Check for lateral movement</li>"
    fi
    echo "<li><b>General:</b></li>"
    echo "<li>Review all findings in detail</li>"
    echo "<li>Cross-reference with threat intelligence</li>"
    echo "<li>Perform memory analysis on suspicious processes</li>"
    echo "</ul>"
    echo "<p class='meta'>Generated by ULTH v2.0.0</p>"
    echo "</body></html>"
  } > "$output_file"
  info "HTML report: $output_file"
}
# ==============================================================================
# ORCHESTRATION
# ==============================================================================
generate_all_reports() {
  section_header "Report Generation"
  if [[ -z "${ULTH_FINDINGS_DB:-}" || -z "${ULTH_TEXT_REPORT:-}" ]]; then
    error "Report paths not initialized"
    return 1
  fi
  generate_json_report
  generate_html_report
  generate_text_report
  generate_markdown_report
  success "All reports generated"
}
# Export functions
export -f read_findings
export -f generate_text_report generate_json_report generate_html_report generate_markdown_report
export -f generate_all_reports
