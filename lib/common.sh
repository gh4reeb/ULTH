#!/usr/bin/env bash
# ==============================================================================
# ULTH Common Utilities Library
# ==============================================================================
# Shared functions used across all modules
# ==============================================================================

# ==============================================================================
# LOGGING AND OUTPUT
# ==============================================================================

log() {
    local level="$1"
    shift
    local msg="$*"
    local timestamp
    timestamp="$(date '+%Y-%m-%d %H:%M:%S')"
    local log_line="[${timestamp}] [${level}] ${msg}"
    if [[ -n "${ULTH_LOG_FILE:-}" ]]; then
        echo "${log_line}" >> "${ULTH_LOG_FILE}" 2>/dev/null || true
    fi
}

log_info() { log "INFO" "$@"; }
log_warn() { log "WARN" "$@"; }
log_error() { log "ERROR" "$@"; }
log_debug() { log "DEBUG" "$@"; }

print_msg() {
    local color="$1"
    shift
    local msg="$*"
    if [[ "${ULTH_QUIET_MODE:-false}" != "true" ]]; then
        echo -e "${color}${msg}${ULTH_C_RESET:-\033[0m}"
    fi
}

info() { print_msg "${ULTH_C_CYAN:-\033[0;36m}" "[INFO] $*"; log_info "$*"; }
warn() { print_msg "${ULTH_C_YELLOW:-\033[0;33m}" "[WARN] $*"; log_warn "$*"; }
error() { print_msg "${ULTH_C_RED:-\033[0;31m}" "[ERROR] $*"; log_error "$*"; }
success() { print_msg "${ULTH_C_GREEN:-\033[0;32m}" "[OK] $*"; log_info "$*"; }
debug() { 
    if [[ "${ULTH_VERBOSE_MODE:-false}" == "true" ]]; then 
        print_msg "${ULTH_C_DIM:-\033[2m}" "[DEBUG] $*"
    fi
    log_debug "$*"
}

section_header() {
    local title="$*"
    if [[ "${ULTH_QUIET_MODE:-false}" != "true" ]]; then
        echo ""
        echo -e "${ULTH_C_BOLD:-\033[1m}${ULTH_C_BLUE:-\033[0;34m}════════════════════════════════════════════════════════════════════${ULTH_C_RESET:-\033[0m}"
        echo -e "${ULTH_C_BOLD:-\033[1m}${ULTH_C_BLUE:-\033[0;34m}  ${title}${ULTH_C_RESET:-\033[0m}"
        echo -e "${ULTH_C_BOLD:-\033[1m}${ULTH_C_BLUE:-\033[0;34m}════════════════════════════════════════════════════════════════════${ULTH_C_RESET:-\033[0m}"
    fi
    log_info "=== SECTION: ${title} ==="
}

sub_header() {
    local title="$*"
    if [[ "${ULTH_QUIET_MODE:-false}" != "true" ]]; then
        echo -e "${ULTH_C_BOLD:-\033[1m}${ULTH_C_CYAN:-\033[0;36m}  ── ${title} ──${ULTH_C_RESET:-\033[0m}"
    fi
}

# ==============================================================================
# COMMAND UTILITIES
# ==============================================================================

cmd_exists() {
    command -v "$1" &>/dev/null
}

safe_cmd() {
    local cmd="$1"
    shift
    if cmd_exists "${cmd}"; then
        "${cmd}" "$@" 2>/dev/null || return $?
    else
        return 127
    fi
}

# ==============================================================================
# COLOR INITIALIZATION
# ==============================================================================

init_colors() {
    export ULTH_C_RESET='\033[0m'
    export ULTH_C_RED='\033[0;31m'
    export ULTH_C_GREEN='\033[0;32m'
    export ULTH_C_YELLOW='\033[0;33m'
    export ULTH_C_BLUE='\033[0;34m'
    export ULTH_C_MAGENTA='\033[0;35m'
    export ULTH_C_CYAN='\033[0;36m'
    export ULTH_C_BOLD='\033[1m'
    export ULTH_C_DIM='\033[2m'

    if [[ "${ULTH_NO_COLOR:-false}" == "true" ]] || [[ ! -t 1 ]]; then
        export ULTH_C_RESET="" ULTH_C_RED="" ULTH_C_GREEN="" ULTH_C_YELLOW="" \
               ULTH_C_BLUE="" ULTH_C_MAGENTA="" ULTH_C_CYAN="" ULTH_C_BOLD="" ULTH_C_DIM=""
    fi
}

# ==============================================================================
# FILE AND PATH UTILITIES
# ==============================================================================

file_readable() {
    [[ -r "$1" ]]
}

file_writable() {
    [[ -w "$1" ]]
}

file_executable() {
    [[ -x "$1" ]]
}

path_absolute() {
    local path="$1"
    if [[ "${path:0:1}" == "/" ]]; then
        echo "$path"
    else
        echo "$(cd "$(dirname "$path")" && pwd)/$(basename "$path")"
    fi
}

# ==============================================================================
# ARRAY UTILITIES
# ==============================================================================

array_contains() {
    local value="$1"
    shift
    local array=("$@")
    
    for item in "${array[@]}"; do
        if [[ "$item" == "$value" ]]; then
            return 0
        fi
    done
    return 1
}

# ==============================================================================
# FINDING MANAGEMENT
# ==============================================================================

add_finding() {
    local severity="$1"
    local confidence="$2"
    local category="$3"
    local title="$4"
    local description="${5:-}"
    local evidence="${6:-}"
    local recommendation="${7:-Investigate and verify if this is authorized.}"
    local mitre="${8:-}"

    if [[ -z "${ULTH_FINDINGS_DB:-}" ]]; then
        debug "Findings DB not initialized"
        return 1
    fi

    ((ULTH_FINDING_COUNT++)) || true

    case "${severity}" in
        CRITICAL) ((ULTH_CRITICAL_COUNT++)) || true ;;
        HIGH)     ((ULTH_HIGH_COUNT++)) || true ;;
        MEDIUM)   ((ULTH_MEDIUM_COUNT++)) || true ;;
        LOW)      ((ULTH_LOW_COUNT++)) || true ;;
        INFO)     ((ULTH_INFO_COUNT++)) || true ;;
    esac

    local timestamp
    timestamp="$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')"

    local severity_color="${ULTH_C_DIM}"
    case "${severity}" in
        CRITICAL) severity_color="${ULTH_C_RED}${ULTH_C_BOLD}" ;;
        HIGH)     severity_color="${ULTH_C_RED}" ;;
        MEDIUM)   severity_color="${ULTH_C_YELLOW}" ;;
        LOW)      severity_color="${ULTH_C_GREEN}" ;;
        INFO)     severity_color="${ULTH_C_CYAN}" ;;
    esac

    if [[ "${ULTH_QUIET_MODE:-false}" != "true" ]]; then
        echo -e "  ${severity_color}[${severity}]${ULTH_C_RESET} (${confidence}) ${category}: ${title}"
        if [[ -n "${description}" && "${ULTH_VERBOSE_MODE:-false}" == "true" ]]; then
            echo -e "    ${ULTH_C_DIM}${description}${ULTH_C_RESET}"
        fi
    fi

    # Escape fields for storage
    local json_title json_desc json_evid json_rec json_mitre
    json_title="$(printf '%s' "$title" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
    json_desc="$(printf '%s' "$description" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
    json_evid="$(printf '%s' "$evidence" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
    json_rec="$(printf '%s' "$recommendation" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"
    json_mitre="$(printf '%s' "$mitre" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "${timestamp}" "${severity}" "${confidence}" "${category}" \
        "${json_title}" "${json_desc}" "${json_evid}" "${json_rec}" "${json_mitre}" >> "${ULTH_FINDINGS_DB}"

    log_info "FINDING: [${severity}] [${confidence}] ${category}: ${title}"
}

# Export functions
export -f log log_info log_warn log_error log_debug
export -f print_msg info warn error success debug
export -f section_header sub_header
export -f init_colors
export -f cmd_exists safe_cmd
export -f file_readable file_writable file_executable path_absolute
export -f array_contains
export -f add_finding
