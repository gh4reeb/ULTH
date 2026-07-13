#!/usr/bin/env bash
# ==============================================================================
# ULTH Processes Module  
# ==============================================================================
# Detects suspicious processes, reverse shells, and hidden execution

# ==============================================================================
# PROCESS SCANNING
# ==============================================================================

scan_processes() {
    section_header "Scanning Process Anomalies"

    debug "Building process cache"
    build_process_cache || true

    scan_reverse_shells
    scan_deleted_binaries
    scan_suspicious_parents
}

# ==============================================================================
# PROCESS CACHE
# ==============================================================================

build_process_cache() {
    # Cache process list to avoid multiple ps calls
    ps auxww > "${ULTH_CACHE_PROCESSES}" 2>/dev/null || return 1
    debug "Process cache built: ${ULTH_CACHE_PROCESSES}"
}

# ==============================================================================
# REVERSE SHELL DETECTION
# ==============================================================================

scan_reverse_shells() {
    sub_header "Detecting Reverse Shells"

    if [[ ! -f "${ULTH_CACHE_PROCESSES}" ]]; then
        debug "Process cache not available"
        return 1
    fi

    # Look for common reverse shell patterns
    local patterns=(
        'bash.*-i.*\/dev\/tcp'
        'sh.*-i.*\/dev\/tcp'
        'nc.*-e.*bash'
        'ncat.*-e.*bash'
        'socat.*exec:bash'
    )

    for pattern in "${patterns[@]}"; do
        if grep -E "$pattern" "${ULTH_CACHE_PROCESSES}" 2>/dev/null | while read -r line; do
            local pid confidence="Low"
            pid=$(echo "$line" | awk '{print $2}')

            # Check for multiple indicators to increase confidence
            if grep -q "inet" "${ULTH_CACHE_PROCESSES}" "$pid" 2>/dev/null; then
                confidence="Medium"
            fi

            add_finding "MEDIUM" "$confidence" "Process Execution" \
                "Possible reverse shell pattern detected" \
                "Process appears to use shell redirection to network" \
                "PID=$pid Pattern=$pattern" \
                "Kill suspicious process, review parent, collect memory" \
                "T1059"
        done; then
            :
        fi
    done
}

# ==============================================================================
# DELETED BINARY DETECTION
# ==============================================================================

scan_deleted_binaries() {
    sub_header "Detecting Deleted Executables"

    # Look for processes with (deleted) in their path
    # This indicates the binary was removed from disk while running
    if grep -E '\(deleted\)' "${ULTH_CACHE_PROCESSES}" 2>/dev/null | while read -r line; do
        local pid
        pid=$(echo "$line" | awk '{print $2}')

        add_finding "HIGH" "High" "Process Execution" \
            "Deleted binary still running in memory" \
            "Executable file has been removed from disk" \
            "PID=$pid" \
            "Collect memory dump, kill process, investigate binary origin" \
            "T1036.003"
    done; then
        :
    fi
}

# ==============================================================================
# SUSPICIOUS PARENT PROCESS DETECTION
# ==============================================================================

scan_suspicious_parents() {
    sub_header "Detecting Suspicious Process Chains"

    # Look for suspicious parent-child relationships
    # Examples: web server spawning bash, init spawning reverse shell, etc.
    debug "Process chain analysis not yet fully implemented"
}

# Export functions
export -f scan_processes
export -f build_process_cache
export -f scan_reverse_shells
export -f scan_deleted_binaries
export -f scan_suspicious_parents
