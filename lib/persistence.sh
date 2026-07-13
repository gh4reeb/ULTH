#!/usr/bin/env bash
# ==============================================================================
# ULTH Persistence Module
# ==============================================================================
# Detects persistence mechanisms: cron, systemd, LD_PRELOAD, SSH, etc.

# ==============================================================================
# PERSISTENCE SCANNING
# ==============================================================================

scan_persistence() {
    section_header "Scanning Persistence Mechanisms"

    scan_cron_jobs
    scan_systemd_services
    scan_ssh_backdoors
    scan_ld_preload
    scan_init_scripts
}

# ==============================================================================
# CRON JOB SCANNING
# ==============================================================================

scan_cron_jobs() {
    sub_header "Scanning Cron Jobs"

    # Scan /etc/cron* directories
    local cron_dirs=(/etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly)

    for cron_dir in "${cron_dirs[@]}"; do
        if [[ ! -d "$cron_dir" ]]; then
            continue
        fi

        while IFS= read -r cron_file; do
            # Skip backup files
            [[ "$cron_file" =~ \.(bak|orig|swp)$ ]] && continue

            while read -r line; do
                # Skip comments and empty lines
                [[ "$line" =~ ^[[:space:]]*# ]] && continue
                [[ -z "${line//[[:space:]]/}" ]] && continue

                # Check if cron command references /tmp or suspicious patterns
                if [[ "$line" =~ /tmp/ || "$line" =~ /dev/shm/ ]]; then
                    add_finding "MEDIUM" "Medium" "Persistence" \
                        "Suspicious cron job detected" \
                        "Cron job references /tmp or /dev/shm" \
                        "File=$cron_file Line=$line" \
                        "Review and remove unauthorized cron job" \
                        "T1053.006"
                fi

                # Check for curl/wget download and execute patterns
                if [[ "$line" =~ curl.*\|.*bash || "$line" =~ wget.*-O.*- ]]; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Download and execute cron job" \
                        "Cron job downloads and executes remote code" \
                        "File=$cron_file" \
                        "Remove immediately and investigate" \
                        "T1053.006"
                fi

            done < "$cron_file"

        done < <(find "$cron_dir" -type f 2>/dev/null)
    done

    # Scan user crontabs (if accessible)
    if [[ -d /var/spool/cron/crontabs ]]; then
        while IFS= read -r cron_file; do
            local username
            username=$(basename "$cron_file")

            # Skip whitelisted users
            if is_whitelisted_user "$username"; then
                continue
            fi

            while read -r line; do
                [[ "$line" =~ ^[[:space:]]*# ]] && continue
                [[ -z "${line//[[:space:]]/}" ]] && continue

                if [[ "$line" =~ /tmp/ || "$line" =~ curl.*bash || "$line" =~ wget ]]; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious user cron job" \
                        "User $username has suspicious cron entry" \
                        "User=$username Job=$line" \
                        "Remove cron job and investigate user" \
                        "T1053.006"
                fi

            done < "$cron_file"

        done < <(find /var/spool/cron/crontabs -type f 2>/dev/null)
    fi
}

# ==============================================================================
# SYSTEMD SERVICE SCANNING
# ==============================================================================

scan_systemd_services() {
    sub_header "Scanning Systemd Services"

    # Scan /etc/systemd/system for suspicious services
    if [[ ! -d /etc/systemd/system ]]; then
        debug "systemd directory not found"
        return 0
    fi

    while IFS= read -r service_file; do
        [[ -z "$service_file" ]] && continue

        # Look for suspicious ExecStart values
        while read -r line; do
            if [[ "$line" =~ ^ExecStart ]]; then
                if [[ "$line" =~ /tmp/ || "$line" =~ /dev/shm/ || "$line" =~ \.so ]]; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious systemd service" \
                        "Service references /tmp, /dev/shm, or library injection" \
                        "File=$(basename $service_file) ExecStart=$line" \
                        "Disable and remove service unit file" \
                        "T1543.002"
                fi
            fi
        done < "$service_file"

    done < <(find /etc/systemd/system -name "*.service" 2>/dev/null)
}

# ==============================================================================
# SSH BACKDOOR DETECTION
# ==============================================================================

scan_ssh_backdoors() {
    sub_header "Detecting SSH Backdoors"

    # Check root's authorized_keys for suspicious entries
    local root_keys="/root/.ssh/authorized_keys"
    if [[ -f "$root_keys" ]]; then
        local key_count
        key_count=$(wc -l < "$root_keys" 2>/dev/null || echo 0)

        if [[ $key_count -gt 5 ]]; then
            add_finding "MEDIUM" "Medium" "Persistence" \
                "Multiple SSH keys in root authorized_keys" \
                "Unusual number of keys may indicate compromise" \
                "keys=$key_count file=$root_keys" \
                "Review all keys, remove unauthorized entries" \
                "T1098.004"
        fi
    fi

    # Check /root/.ssh/config for suspicious entries
    local ssh_config="/root/.ssh/config"
    if [[ -f "$ssh_config" ]]; then
        if grep -q "ProxyCommand\|HostKeyAlias" "$ssh_config" 2>/dev/null; then
            add_finding "LOW" "Low" "Persistence" \
                "Suspicious SSH config entries" \
                "SSH config contains proxy or alias configurations" \
                "file=$ssh_config" \
                "Review SSH configuration for unauthorized changes" \
                "T1021.006"
        fi
    fi
}

# ==============================================================================
# LD_PRELOAD DETECTION
# ==============================================================================

scan_ld_preload() {
    sub_header "Detecting LD_PRELOAD Injection"

    # Check for /etc/ld.so.preload
    local ld_preload_file="/etc/ld.so.preload"
    if [[ -f "$ld_preload_file" ]]; then
        while read -r lib; do
            [[ -z "$lib" ]] && continue
            [[ "$lib" =~ ^# ]] && continue

            if [[ ! -f "$lib" ]]; then
                add_finding "HIGH" "High" "Privilege Escalation" \
                    "Missing LD_PRELOAD library" \
                    "LD_PRELOAD references non-existent library" \
                    "lib=$lib" \
                    "Remove from /etc/ld.so.preload immediately" \
                    "T1547.015"
            elif [[ -w "$lib" ]]; then
                add_finding "HIGH" "High" "Privilege Escalation" \
                    "Writable LD_PRELOAD library" \
                    "LD_PRELOAD library is world-writable" \
                    "lib=$lib" \
                    "Fix permissions, investigate library" \
                    "T1547.015"
            fi

        done < "$ld_preload_file"
    fi

    # Check shell RC files for LD_PRELOAD
    for rc_file in /root/.bashrc /root/.zshrc /root/.profile; do
        if [[ -f "$rc_file" ]]; then
            if grep -q "LD_PRELOAD" "$rc_file" 2>/dev/null; then
                add_finding "MEDIUM" "Medium" "Privilege Escalation" \
                    "LD_PRELOAD in shell configuration" \
                    "Shell RC file sets LD_PRELOAD variable" \
                    "file=$rc_file" \
                    "Remove LD_PRELOAD assignment from shell config" \
                    "T1547.015"
            fi
        fi
    done
}

# ==============================================================================
# INIT SCRIPT SCANNING
# ==============================================================================

scan_init_scripts() {
    sub_header "Scanning Init Scripts"

    # Scan /etc/init.d for suspicious scripts
    if [[ ! -d /etc/init.d ]]; then
        debug "init.d directory not found"
        return 0
    fi

    while IFS= read -r script; do
        [[ -z "$script" ]] && continue

        if grep -q "/tmp\|/dev/shm" "$script" 2>/dev/null; then
            add_finding "MEDIUM" "Medium" "Persistence" \
                "Init script with suspicious paths" \
                "init.d script references /tmp or /dev/shm" \
                "script=$(basename $script)" \
                "Review and remove suspicious init script" \
                "T1037"
        fi

    done < <(find /etc/init.d -type f 2>/dev/null)
}

# Export functions
export -f scan_persistence
export -f scan_cron_jobs
export -f scan_systemd_services
export -f scan_ssh_backdoors
export -f scan_ld_preload
export -f scan_init_scripts
