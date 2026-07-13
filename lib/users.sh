#!/usr/bin/env bash
# ==============================================================================
# ULTH Users Module
# ==============================================================================
# Detects suspicious user accounts and permission anomalies

# ==============================================================================
# USER ACCOUNT SCANNING
# ==============================================================================

scan_users() {
    section_header "Scanning User Accounts"

    scan_suspicious_users
    scan_privilege_escalation
    scan_shell_access
}

# ==============================================================================
# SUSPICIOUS USER DETECTION
# ==============================================================================

scan_suspicious_users() {
    sub_header "Detecting Suspicious Users"

    if [[ ! -f /etc/passwd ]]; then
        warn "Cannot access /etc/passwd"
        return 1
    fi

    while IFS=: read -r username password uid gid gecos home shell; do
        # Skip empty lines
        [[ -z "$username" ]] && continue

        # Skip whitelisted users
        if is_whitelisted_user "$username"; then
            debug "User whitelisted: $username"
            continue
        fi

        # Check for UID 0 (root privilege)
        if [[ "$uid" == "0" && "$username" != "root" ]]; then
            add_finding "HIGH" "High" "User Account" \
                "Non-root user with UID 0" \
                "User $username has UID 0 (root equivalent)" \
                "uid=$uid user=$username shell=$shell" \
                "Review user $username - remove UID 0 assignment if unauthorized" \
                "T1136.001"
        fi

        # Check for empty password hash (shadow file needed, but /etc/passwd check is basic)
        # Note: Real check needs /etc/shadow access
        if [[ "$password" == "" || "$password" == "!" ]]; then
            debug "Checking empty password for: $username"
            # This would require /etc/shadow access
        fi

        # Check for recently added users (would need stat on /etc/passwd)
        # This is a placeholder for timestamp-based detection

    done < /etc/passwd
}

# ==============================================================================
# PRIVILEGE ESCALATION DETECTION
# ==============================================================================

scan_privilege_escalation() {
    sub_header "Detecting Privilege Escalation Mechanisms"

    if [[ ! -f /etc/sudoers ]]; then
        debug "sudoers file not accessible"
        return 1
    fi

    # Check for NOPASSWD sudo rules
    if grep -E "^[^#]*NOPASSWD" /etc/sudoers 2>/dev/null | grep -v "^#" | while read -r line; do
        add_finding "MEDIUM" "Medium" "Privilege Escalation" \
            "NOPASSWD sudo rule detected" \
            "NOPASSWD allows command execution without password" \
            "Rule: $line" \
            "Review and remove NOPASSWD rules unless explicitly authorized" \
            "T1548"
    done; then
        :
    fi
}

# ==============================================================================
# SHELL ACCESS DETECTION
# ==============================================================================

scan_shell_access() {
    sub_header "Detecting Unusual Shell Access"

    local non_login_shells=0
    local unusual_shells=0

    while IFS=: read -r username password uid gid gecos home shell; do
        [[ -z "$username" ]] && continue

        # Skip whitelisted users
        if is_whitelisted_user "$username"; then
            continue
        fi

        # Check if shell is in whitelist
        if ! is_whitelisted_shell "$shell"; then
            # Check if it's a real shell
            if [[ ! -x "$shell" ]]; then
                debug "Invalid shell for $username: $shell"
            else
                ((unusual_shells++)) || true
                add_finding "LOW" "Medium" "Shell Configuration" \
                    "Unusual shell for system account" \
                    "User $username has non-standard shell" \
                    "user=$username shell=$shell" \
                    "Verify if user requires this shell" \
                    "T1021"
            fi
        fi

    done < /etc/passwd
}

# ==============================================================================
# SSH KEY SCANNING (placeholder)
# ==============================================================================

scan_ssh_keys() {
    sub_header "Scanning SSH Authorized Keys"

    # This would scan all users' ~/.ssh/authorized_keys for suspicious keys
    # Placeholder for future implementation
    debug "SSH key scanning not yet implemented in modular version"
}

# Export functions
export -f scan_users
export -f scan_suspicious_users
export -f scan_privilege_escalation
export -f scan_shell_access
export -f scan_ssh_keys
