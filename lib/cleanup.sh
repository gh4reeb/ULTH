#!/usr/bin/env bash
# ==============================================================================
# ULTH Cleanup and Trap Handling Module
# ==============================================================================
# Manages temporary files and cleanup on script exit

# ==============================================================================
# CLEANUP FUNCTIONS
# ==============================================================================

cleanup_temp_files() {
    local exit_code=$?

    if [[ -z "${ULTH_KEEP_TEMP:-}" || "${ULTH_KEEP_TEMP}" != "true" ]]; then
        # Only delete temporary data, NOT reports
        if [[ -n "${ULTH_SCAN_TMPDIR:-}" && -d "${ULTH_SCAN_TMPDIR}" ]]; then
            debug "Cleaning up temporary directory: ${ULTH_SCAN_TMPDIR}"
            rm -rf "${ULTH_SCAN_TMPDIR}" 2>/dev/null || true
        fi
        # Ensure reports are preserved
        if [[ -n "${ULTH_REPORT_DIR:-}" && -d "${ULTH_REPORT_DIR}" ]]; then
            success "Reports saved to: ${ULTH_REPORT_DIR}"
        fi
    else
        info "Temporary files preserved: ${ULTH_SCAN_TMPDIR}"
    fi

    return $exit_code
}

verify_cleanup() {
    if [[ -z "${ULTH_KEEP_TEMP:-}" || "${ULTH_KEEP_TEMP}" != "true" ]]; then
        if [[ -d "${ULTH_SCAN_TMPDIR}" ]]; then
            error "Temporary directory still exists after cleanup: ${ULTH_SCAN_TMPDIR}"
            ls -la "${ULTH_SCAN_TMPDIR}" 2>/dev/null || true
            return 1
        fi
        debug "Cleanup verification successful"
    fi
    return 0
}

# ==============================================================================
# ERROR HANDLING
# ==============================================================================

trap_error() {
    local exit_code=$?
    local line_no="$1"
    local func="$2"
    local cmd="$3"
    
    if [[ $exit_code -ne 0 ]] && [[ $exit_code -ne 127 ]]; then
        error "Error in ${func} at line ${line_no} (exit code ${exit_code}): ${cmd}"
        log_error "Traceback: ${func}:${line_no}"
    fi
    
    return $exit_code
}

trap_exit() {
    local exit_code=$?
    
    debug "Script exiting with code: $exit_code"
    
    # Verify cleanup
    verify_cleanup || true
    
    if [[ $exit_code -eq 0 ]]; then
        debug "Script completed successfully"
    else
        log_error "Script exited with error code: $exit_code"
    fi
    
    return $exit_code
}

# ==============================================================================
# SIGNAL HANDLING
# ==============================================================================

trap_interrupt() {
    warn "Scan interrupted by user (Ctrl+C)"
    log_warn "Interrupted by SIGINT"
    cleanup_temp_files
    exit 130
}

trap_terminate() {
    warn "Scan terminated by system signal"
    log_warn "Terminated by SIGTERM"
    cleanup_temp_files
    exit 143
}

# ==============================================================================
# SETUP AND INITIALIZATION
# ==============================================================================

setup_trap_handlers() {
    trap 'trap_error "$LINENO" "${FUNCNAME[0]:-main}" "${BASH_COMMAND}"' ERR
    trap 'trap_exit' EXIT
    trap 'trap_interrupt' INT
    trap 'trap_terminate' TERM
    
    debug "Trap handlers installed"
}

setup_temp_directory() {
    # Create temporary directory for scan data
    ULTH_SCAN_TMPDIR="$(mktemp -d -t "ulth_scan_XXXXXX" 2>/dev/null || echo "/tmp/ulth_scan_${ULTH_SCRIPT_PID}")"
    
    if ! mkdir -p "${ULTH_SCAN_TMPDIR}" 2>/dev/null; then
        error "FATAL: Cannot create temp directory"
        exit 1
    fi

    export ULTH_SCAN_TMPDIR

    # Create permanent report directory in script directory
    export ULTH_REPORT_DIR="${ULTH_SCRIPT_DIR}/reports"
    mkdir -p "${ULTH_REPORT_DIR}"
    
    # Create temporary subdirectories (will be cleaned)
    mkdir -p "${ULTH_SCAN_TMPDIR}/data"
    mkdir -p "${ULTH_SCAN_TMPDIR}/cache"

    # Set up report files (permanent location)
    export ULTH_JSON_REPORT="${ULTH_REPORT_DIR}/scan_report.json"
    export ULTH_HTML_REPORT="${ULTH_REPORT_DIR}/scan_report.html"
    export ULTH_TEXT_REPORT="${ULTH_REPORT_DIR}/scan_report.txt"
    export ULTH_MARKDOWN_REPORT="${ULTH_REPORT_DIR}/scan_report.md"
    export ULTH_LOG_FILE="${ULTH_REPORT_DIR}/scan.log"

    # Set up database files (temporary)
    export ULTH_FINDINGS_DB="${ULTH_SCAN_TMPDIR}/data/findings.db"
    export ULTH_CACHE_PROCESSES="${ULTH_SCAN_TMPDIR}/cache/processes.txt"
    export ULTH_CACHE_NETWORK="${ULTH_SCAN_TMPDIR}/cache/network.txt"
    export ULTH_CACHE_MODULES="${ULTH_SCAN_TMPDIR}/cache/modules.txt"
    export ULTH_CACHE_SERVICES="${ULTH_SCAN_TMPDIR}/cache/services.txt"

    # Initialize empty database
    : > "${ULTH_FINDINGS_DB}"

    debug "Temporary directory set up: ${ULTH_SCAN_TMPDIR}"
    debug "Report directory set up: ${ULTH_REPORT_DIR}"
}

# ==============================================================================
# SCAN STATE INITIALIZATION
# ==============================================================================

init_scan_counters() {
    export ULTH_FINDING_COUNT=0
    export ULTH_CRITICAL_COUNT=0
    export ULTH_HIGH_COUNT=0
    export ULTH_MEDIUM_COUNT=0
    export ULTH_LOW_COUNT=0
    export ULTH_INFO_COUNT=0
    
    debug "Scan counters initialized"
}

init_flags() {
    export ULTH_INTERNET_AVAILABLE="${ULTH_INTERNET_AVAILABLE:-false}"
    export ULTH_OFFLINE_MODE="${ULTH_OFFLINE_MODE:-false}"
    export ULTH_VERBOSE_MODE="${ULTH_VERBOSE_MODE:-false}"
    export ULTH_QUIET_MODE="${ULTH_QUIET_MODE:-false}"
    export ULTH_NO_COLOR="${ULTH_NO_COLOR:-false}"
    export ULTH_KEEP_TEMP="${ULTH_KEEP_TEMP:-false}"
    export ULTH_SKIP_NETWORK="${ULTH_SKIP_NETWORK:-false}"
    export ULTH_SKIP_PLUGINS="${ULTH_SKIP_PLUGINS:-true}"
    
    debug "Flags initialized"
}

# ==============================================================================
# TIMESTAMP RECORDING
# ==============================================================================

record_scan_start() {
    export ULTH_SCRIPT_START_EPOCH="$(date +%s)"
    debug "Scan started at: $ULTH_SCRIPT_START_EPOCH"
}

record_scan_end() {
    local end_epoch
    end_epoch="$(date +%s)"
    local duration=$((end_epoch - ULTH_SCRIPT_START_EPOCH))
    
    info "Scan completed in ${duration} seconds"
    debug "Scan ended at: $end_epoch (duration: ${duration}s)"
    
    export ULTH_SCAN_DURATION=$duration
}

# Export functions
export -f cleanup_temp_files verify_cleanup
export -f trap_error trap_exit trap_interrupt trap_terminate
export -f setup_trap_handlers
export -f setup_temp_directory
export -f init_scan_counters init_flags
export -f record_scan_start record_scan_end
