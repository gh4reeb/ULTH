#!/usr/bin/env bash
# ==============================================================================
# ULTH Whitelist Module
# ==============================================================================
# Loads and manages whitelist rules for reducing false positives

# Declare associative arrays for whitelists
declare -gA ULTH_WHITELIST_USERS
declare -gA ULTH_WHITELIST_PASSWORDS
declare -gA ULTH_WHITELIST_SHELLS
declare -gA ULTH_WHITELIST_PROCESSES
declare -gA ULTH_WHITELIST_MODULES
declare -gA ULTH_EXCLUDE_PATHS

# ==============================================================================
# WHITELIST PARSER
# ==============================================================================

load_whitelist() {
    local whitelist_file="${1:-$(dirname "${BASH_SOURCE[0]}")/../rules/whitelist.conf}"

    if [[ ! -f "$whitelist_file" ]]; then
        debug "Whitelist file not found: $whitelist_file"
        return 1
    fi

    debug "Loading whitelist from: $whitelist_file"

    local current_section=""
    local line_num=0

    while IFS= read -r line; do
        ((line_num++)) || true

        # Skip comments and empty lines
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line//[[:space:]]/}" ]] && continue

        # Parse section headers
        if [[ "$line" =~ ^\[([A-Z_]+)\] ]]; then
            current_section="${BASH_REMATCH[1]}"
            debug "Whitelist section: $current_section"
            continue
        fi

        # Parse entries based on section
        case "$current_section" in
            WHITELIST_USERS)
                local user="${line//[[:space:]]/}"
                if [[ -n "$user" ]]; then
                    ULTH_WHITELIST_USERS["$user"]=1
                fi
                ;;
            WHITELIST_PASSWORDS)
                local pw="${line//[[:space:]]/}"
                if [[ -n "$pw" ]]; then
                    ULTH_WHITELIST_PASSWORDS["$pw"]=1
                fi
                ;;
            WHITELIST_SHELLS)
                local shell="${line//[[:space:]]/}"
                if [[ -n "$shell" ]]; then
                    ULTH_WHITELIST_SHELLS["$shell"]=1
                fi
                ;;
            WHITELIST_PROCESSES)
                local proc="${line//[[:space:]]/}"
                if [[ -n "$proc" ]]; then
                    ULTH_WHITELIST_PROCESSES["$proc"]=1
                fi
                ;;
            WHITELIST_MODULES)
                local mod="${line//[[:space:]]/}"
                if [[ -n "$mod" ]]; then
                    ULTH_WHITELIST_MODULES["$mod"]=1
                fi
                ;;
            EXCLUDE_PATHS)
                local path="${line//[[:space:]]/}"
                if [[ -n "$path" ]]; then
                    ULTH_EXCLUDE_PATHS["$path"]=1
                fi
                ;;
        esac
    done < "$whitelist_file"

    debug "Whitelist loaded: users=${#ULTH_WHITELIST_USERS[@]} passwords=${#ULTH_WHITELIST_PASSWORDS[@]} shells=${#ULTH_WHITELIST_SHELLS[@]}"
}

# ==============================================================================
# WHITELIST CHECKING
# ==============================================================================

is_whitelisted_user() {
    local user="$1"
    
    # Check exact match
    if [[ -n "${ULTH_WHITELIST_USERS[$user]:-}" ]]; then
        return 0
    fi

    # Check systemd-* pattern
    if [[ "$user" =~ ^systemd- ]]; then
        return 0
    fi

    return 1
}

is_whitelisted_password() {
    local password="$1"
    
    # Check if password is in whitelist
    if [[ -n "${ULTH_WHITELIST_PASSWORDS[$password]:-}" ]]; then
        return 0
    fi

    # Check for common patterns
    case "$password" in
        \*|\!|\!\*|\*\!)
            return 0
            ;;
        NP)
            return 0
            ;;
    esac

    return 1
}

is_whitelisted_shell() {
    local shell="$1"
    
    if [[ -n "${ULTH_WHITELIST_SHELLS[$shell]:-}" ]]; then
        return 0
    fi

    return 1
}

is_whitelisted_process() {
    local process="$1"
    
    if [[ -n "${ULTH_WHITELIST_PROCESSES[$process]:-}" ]]; then
        return 0
    fi

    # Check patterns
    case "$process" in
        systemd-*)
            return 0
            ;;
        kworker*)
            return 0
            ;;
        ksoftirqd*)
            return 0
            ;;
        kswapd*)
            return 0
            ;;
    esac

    return 1
}

is_whitelisted_module() {
    local module="$1"
    
    if [[ -n "${ULTH_WHITELIST_MODULES[$module]:-}" ]]; then
        return 0
    fi

    # Check patterns
    case "$module" in
        nf_*)
            return 0
            ;;
        xt_*)
            return 0
            ;;
        kvm*)
            return 0
            ;;
        virtio*)
            return 0
            ;;
    esac

    return 1
}

should_exclude_path() {
    local path="$1"
    
    if [[ -n "${ULTH_EXCLUDE_PATHS[$path]:-}" ]]; then
        return 0
    fi

    # Check prefix matches
    for exclude in "${!ULTH_EXCLUDE_PATHS[@]}"; do
        if [[ "$path" == "$exclude"* ]]; then
            return 0
        fi
    done

    return 1
}

# ==============================================================================
# CONFIDENCE SCORING
# ==============================================================================

calculate_confidence() {
    local indicator_count="$1"
    local total_possible="${2:-3}"

    if ((indicator_count >= total_possible)); then
        echo "Very High"
    elif ((indicator_count >= total_possible - 1)); then
        echo "High"
    elif ((indicator_count >= 2)); then
        echo "Medium"
    elif ((indicator_count >= 1)); then
        echo "Low"
    else
        echo "Very Low"
    fi
}

# ==============================================================================
# RULE LOADING
# ==============================================================================

declare -gA ULTH_RULES

load_ioc_rules() {
    local rules_file="${1:-$(dirname "${BASH_SOURCE[0]}")/../rules/iocs.json}"

    if [[ ! -f "$rules_file" ]]; then
        debug "IOC rules file not found: $rules_file"
        return 1
    fi

    if ! cmd_exists jq; then
        debug "jq not available, IOC rules loading skipped"
        return 1
    fi

    debug "Loading IOC rules from: $rules_file"

    # Parse JSON and create rule lookup
    while IFS= read -r rule_line; do
        # Basic JSON parsing (jq would be better but may not be available)
        if [[ "$rule_line" =~ \"id\":\"([^\"]+)\" ]]; then
            local rule_id="${BASH_REMATCH[1]}"
            ULTH_RULES["$rule_id"]=1
            debug "Loaded rule: $rule_id"
        fi
    done < <(jq -c '.iocs[]' "$rules_file" 2>/dev/null)
}

get_rule() {
    local rule_id="$1"
    local rules_file="${2:-$(dirname "${BASH_SOURCE[0]}")/../rules/iocs.json}"

    if ! cmd_exists jq; then
        return 1
    fi

    jq ".iocs[] | select(.id == \"$rule_id\")" "$rules_file" 2>/dev/null
}

# Export functions
export -f load_whitelist
export -f is_whitelisted_user is_whitelisted_password is_whitelisted_shell
export -f is_whitelisted_process is_whitelisted_module
export -f should_exclude_path
export -f calculate_confidence
export -f load_ioc_rules get_rule
