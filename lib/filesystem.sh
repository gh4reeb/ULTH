#!/usr/bin/env bash
# ==============================================================================
# ULTH Filesystem Module
# ==============================================================================
# Detects suspicious files, web shells, and permission anomalies

# ==============================================================================
# FILESYSTEM SCANNING
# ==============================================================================

scan_filesystem() {
    section_header "Scanning Filesystem"

    scan_web_shells
    scan_suid_binaries
    scan_world_writable
    scan_tmp_execution
}

# ==============================================================================
# WEB SHELL DETECTION
# ==============================================================================

scan_web_shells() {
    sub_header "Detecting Web Shells"

    # Define web root directories to scan
    local web_dirs=(
        /var/www
        /srv/www
        /srv/http
        /var/www/html
        /home/*/public_html
        /opt/html
    )

    # Common web shell indicators
    local web_extensions=("php" "asp" "aspx" "jsp" "jspx")

    for web_dir in "${web_dirs[@]}"; do
        [[ ! -d "$web_dir" ]] && continue

        for ext in "${web_extensions[@]}"; do
            # Find recent files in web directories
            while IFS= read -r file; do
                [[ -z "$file" ]] && continue

                # Check file size (unusually small files can be indicators)
                if [[ -f "$file" ]]; then
                    local file_size
                    file_size=$(stat -f%z "$file" 2>/dev/null || stat -c%s "$file" 2>/dev/null || echo 0)

                    if [[ $file_size -lt 1000 ]] && [[ $file_size -gt 0 ]]; then
                        # Check for shell execution patterns
                        if grep -q "system\|exec\|passthru\|shell_exec\|eval\|assert" "$file" 2>/dev/null; then
                            add_finding "CRITICAL" "High" "Web Shell" \
                                "Suspected web shell in web root" \
                                "Small $ext file with execution functions" \
                                "file=$file size=$file_size" \
                                "Remove file immediately, review access logs" \
                                "T1505.003"
                        fi
                    fi
                fi

            done < <(find "$web_dir" -name "*.$ext" -type f 2>/dev/null | head -50)
        done
    done
}

# ==============================================================================
# SUID BINARY DETECTION
# ==============================================================================

scan_suid_binaries() {
    sub_header "Scanning SUID Binaries"

    # Find recently modified SUID binaries
    while IFS= read -r file; do
        [[ -z "$file" ]] && continue

        local file_user
        file_user=$(stat -c %U "$file" 2>/dev/null || stat -f %Su "$file" 2>/dev/null || echo "unknown")

        # Check if SUID binary is owned by non-root
        if [[ "$file_user" != "root" ]]; then
            add_finding "MEDIUM" "Medium" "File Permission" \
                "SUID binary not owned by root" \
                "SUID bit set on binary owned by non-root user" \
                "file=$file owner=$file_user" \
                "Review and remove SUID bit if not authorized" \
                "T1548"
        fi

        # Check for SUID binaries in unusual locations
        if [[ "$file" =~ /tmp/|/var/tmp/|/dev/shm/ ]]; then
            add_finding "HIGH" "High" "File Permission" \
                "SUID binary in temporary directory" \
                "SUID binary found in /tmp or similar" \
                "file=$file" \
                "Remove immediately, investigate source" \
                "T1548"
        fi

    done < <(find / -perm -4000 -type f 2>/dev/null | head -100)
}

# ==============================================================================
# WORLD-WRITABLE FILES
# ==============================================================================

scan_world_writable() {
    sub_header "Finding World-Writable Files in System Directories"

    local critical_dirs=(
        /etc
        /usr/bin
        /usr/sbin
        /bin
        /sbin
        /boot
    )

    for dir in "${critical_dirs[@]}"; do
        [[ ! -d "$dir" ]] && continue

        while IFS= read -r file; do
            [[ -z "$file" ]] && continue

            if [[ -f "$file" && -w "$file" ]]; then
                add_finding "HIGH" "High" "File Permission" \
                    "World-writable file in system directory" \
                    "World-writable permissions on system file" \
                    "file=$file perms=$(stat -c %a $file 2>/dev/null || stat -f %A $file 2>/dev/null)" \
                    "Restrict file permissions immediately" \
                    "T1098"
            fi

        done < <(find "$dir" -perm -002 -type f 2>/dev/null | head -50)
    done
}

# ==============================================================================
# /TMP EXECUTION DETECTION
# ==============================================================================

scan_tmp_execution() {
    sub_header "Detecting Executables in Temporary Directories"

    local tmp_dirs=(/tmp /var/tmp /dev/shm)

    for tmp_dir in "${tmp_dirs[@]}"; do
        [[ ! -d "$tmp_dir" ]] && continue

        while IFS= read -r file; do
            [[ -z "$file" ]] && continue

            if [[ -x "$file" ]]; then
                # Skip common temporary files
                if [[ ! "$file" =~ \.(tmp|lock|pid)$ ]]; then
                    add_finding "MEDIUM" "Medium" "File Execution" \
                        "Executable in temporary directory" \
                        "Executable file found in $tmp_dir" \
                        "file=$file" \
                        "Review and remove unauthorized executable" \
                        "T1036.003"
                fi
            fi

        done < <(find "$tmp_dir" -type f 2>/dev/null | head -50)
    done
}

# Export functions
export -f scan_filesystem
export -f scan_web_shells
export -f scan_suid_binaries
export -f scan_world_writable
export -f scan_tmp_execution
