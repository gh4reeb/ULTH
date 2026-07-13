#!/usr/bin/env bash
# ==============================================================================
# ULTH Network Module
# ==============================================================================
# Detects suspicious network connections and anomalies

# ==============================================================================
# NETWORK SCANNING
# ==============================================================================

scan_network() {
    section_header "Scanning Network Activity"

    if [[ "${ULTH_SKIP_NETWORK:-false}" == "true" ]]; then
        info "Network scanning skipped"
        return 0
    fi

    scan_listening_ports
    scan_established_connections
    scan_suspicious_sockets
}

# ==============================================================================
# LISTENING PORTS
# ==============================================================================

scan_listening_ports() {
    sub_header "Analyzing Listening Ports"

    # Use ss command if available, otherwise netstat
    local listening_output=""

    if cmd_exists ss; then
        listening_output=$(ss -tlnup 2>/dev/null || true)
    elif cmd_exists netstat; then
        listening_output=$(netstat -tlnup 2>/dev/null || true)
    else
        debug "Neither ss nor netstat available for port scanning"
        return 1
    fi

    # Cache for later analysis
    echo "$listening_output" > "${ULTH_CACHE_NETWORK}" 2>/dev/null || true

    # Check for suspicious listening ports
    # Look for services on non-standard ports
    if echo "$listening_output" | grep -E ':(666[6-9]|7777|8888|9999|4444)' 2>/dev/null | while read -r line; do
        local port
        port=$(echo "$line" | grep -oE ':[0-9]+' | tail -1 | tr -d ':')

        add_finding "LOW" "Low" "Network" \
            "Service listening on non-standard port" \
            "Unusual service port detected" \
            "Port=$port" \
            "Verify if service is authorized" \
            "T1571"
    done; then
        :
    fi
}

# ==============================================================================
# ESTABLISHED CONNECTIONS
# ==============================================================================

scan_established_connections() {
    sub_header "Analyzing Established Connections"

    # Look for outbound connections to suspicious IPs
    if [[ ! -f "${ULTH_CACHE_NETWORK}" ]]; then
        debug "Network cache not available"
        return 1
    fi

    # Check for connections to known suspicious IP ranges (this is simplified)
    # In production, would check against threat intelligence feeds
    if grep -E "ESTAB" "${ULTH_CACHE_NETWORK}" 2>/dev/null | while read -r line; do
        # This is a placeholder for deeper analysis
        debug "Connection: $line"
    done; then
        :
    fi
}

# ==============================================================================
# SUSPICIOUS SOCKETS
# ==============================================================================

scan_suspicious_sockets() {
    sub_header "Detecting Suspicious Sockets"

    # Check for unusual socket types in /proc/net
    if [[ ! -d /proc/net ]]; then
        debug "Cannot access /proc/net"
        return 1
    fi

    # Look for raw sockets (often used by rootkits/sniffers)
    if [[ -f /proc/net/raw ]]; then
        local raw_count
        raw_count=$(wc -l < /proc/net/raw 2>/dev/null || echo 0)

        if [[ $raw_count -gt 1 ]]; then
            add_finding "MEDIUM" "Medium" "Network" \
                "Raw sockets detected" \
                "Raw socket access detected - potential packet sniffing" \
                "raw_sockets=$raw_count" \
                "Identify and remove packet capture tools" \
                "T1040"
        fi
    fi
}

# Export functions
export -f scan_network
export -f scan_listening_ports
export -f scan_established_connections
export -f scan_suspicious_sockets
