#!/usr/bin/env bash
# ==============================================================================
# ULTH Users & Authentication IOC Module (Optimized & Evasion-Resistant)
# ==============================================================================

# ------------------------------------------------------------------------------
# Main entry point
# ------------------------------------------------------------------------------
scan_users() {
    section_header "Users and Authentication IOC Analysis"

    if [[ ! -r /etc/passwd ]]; then
        warn "/etc/passwd unavailable"
        return
    fi

    check_uid_zero_accounts
    check_spoofed_usernames
    check_privileged_group_members
    check_duplicate_uids
    check_duplicate_gids
    check_account_consistency
    check_user_shells
    check_user_home_anomalies

    if [[ -r /etc/shadow ]]; then
        check_password_states
        check_password_hash_algorithms
        check_password_age_policy
        check_expired_accounts
    fi

    check_sudo_configuration
    check_ld_preload
    check_ssh_configuration
    check_authorized_keys
    check_pam_configuration
    check_linux_capabilities
    check_authentication_binary_integrity
    check_package_integrity
    check_immutable_auth_files
    check_authentication_file_changes
}

# ------------------------------------------------------------------------------
# Helper Functions
# ------------------------------------------------------------------------------
_is_human_user() {
    local uid="$1"
    local shell="$2"
    [[ "$uid" -ge 1000 ]] && [[ "$shell" != */nologin && "$shell" != */false ]]
}

_get_field() {
    local user="$1"
    local field="$2"
    awk -F: -v u="$user" -v f="$field" '$1==u {print $f}' /etc/passwd
}

# ------------------------------------------------------------------------------
# UID 0 & Spoofed Account Detection
# ------------------------------------------------------------------------------
check_uid_zero_accounts() {
    sub_header "UID 0 Accounts"
    while IFS=: read -r user _ uid _ _ home shell; do
        [[ "$uid" != "0" ]] && continue
        [[ "$user" == "root" ]] && continue

        if is_whitelisted "uid_zero" "$user" ""; then
            continue
        fi

        add_finding "CRITICAL" "Critical" "Users" \
            "Non-root UID 0 account detected: $user" \
            "User: $user
UID: $uid
Home: $home
Shell: $shell" \
            "UID 0 accounts have unrestricted root privileges. Attackers frequently create UID 0 backdoors or modify existing user UIDs to 0 for persistence." \
            "Immediately verify ownership. Remove or lock unauthorized accounts and review authentication logs." \
            "T1078.001,T1136.001"
    done < /etc/passwd
}

check_spoofed_usernames() {
    sub_header "Spoofed/Malformed Usernames"
    # Detect spaces, tabs, or non-ASCII characters which can spoof "root" or hide entries
    while IFS=: read -r user rest; do
        [[ -z "$user" ]] && continue
        
        if [[ "$user" =~ [[:space:]] ]] || [[ "$user" =~ [^[:print:]] ]]; then
            add_finding "CRITICAL" "Critical" "Users" \
                "Malformed/obfuscated username detected" \
                "Username contains whitespace or non-printable characters: '$user'
Full line: $user:$rest" \
                "Attackers use invisible characters or spaces (e.g., 'root ') to bypass naive grep checks or hide accounts in UI." \
                "Inspect /etc/passwd directly with 'cat -A /etc/passwd' and remove the malicious entry." \
                "T1036.004,T1136.001"
        fi
    done < /etc/passwd
}

# ------------------------------------------------------------------------------
# Privileged Group Membership
# ------------------------------------------------------------------------------
check_privileged_group_members() {
    sub_header "Privileged Group Membership"
    local groups=("root" "sudo" "wheel" "docker" "lxd" "libvirt" "disk" "shadow")

    for group in "${groups[@]}"; do
        local members
        members=$(getent group "$group" 2>/dev/null | awk -F: '{print $4}')
        [[ -z "$members" ]] && continue

        IFS=',' read -ra users <<< "$members"
        for user in "${users[@]}"; do
            [[ -z "$user" ]] && continue
            local uid
            uid=$(_get_field "$user" 3)
            [[ -z "$uid" ]] && continue

            case "$group" in
                root)
                    if [[ "$user" != "root" ]]; then
                        add_finding "CRITICAL" "Critical" "Users" \
                            "Non-root user belongs to root group: $user" \
                            "User: $user (UID: $uid)" \
                            "Root group membership can grant access to root-owned files and potentially full privileges depending on umask/dac overrides." \
                            "Remove user from root group unless explicitly required." \
                            "T1078.001"
                    fi
                    ;;
                docker|lxd|disk)
                    if _is_human_user "$uid" "$(_get_field "$user" 7)"; then
                        add_finding "HIGH" "High" "Users" \
                            "User has container/disk escalation group: $user -> $group" \
                            "User: $user (UID: $uid)" \
                            "Membership in $group allows trivial privilege escalation (e.g., mounting host rootfs inside a container)." \
                            "Review whether this access is required. Remove unnecessary memberships." \
                            "T1068"
                    fi
                    ;;
                shadow)
                    add_finding "HIGH" "High" "Users" \
                        "User has access to shadow hashes: $user -> $group" \
                        "User: $user (UID: $uid)" \
                        "Direct read access to /etc/shadow enables offline password cracking." \
                        "Remove from shadow group immediately." \
                        "T1003.008"
                    ;;
            esac
        done
    done
}

# ------------------------------------------------------------------------------
# Duplicate UID/GID Detection (Optimized)
# ------------------------------------------------------------------------------
check_duplicate_uids() {
    sub_header "Duplicate UID Detection"
    awk -F: '
    { count[$3]++; if (count[$3] == 1) users[$3] = $1; else users[$3] = users[$3] "," $1 }
    END { for (uid in users) { if (count[uid] > 1) print uid ":" users[uid] } }
    ' /etc/passwd | while IFS=: read -r uid users; do
        [[ "$uid" == "0" ]] && continue # Handled by UID 0 check
        add_finding "HIGH" "High" "Users" \
            "Duplicate UID detected: $uid" \
            "Accounts sharing UID $uid:
 $users" \
            "Multiple accounts sharing the same UID share file ownership and permissions. Attackers use this to hide access behind legitimate accounts." \
            "Review UID assignments and normalize accounts." \
            "T1078.001"
    done
}

check_duplicate_gids() {
    sub_header "Duplicate Primary GID Detection"
    # Only flag duplicates for human users (UID >= 1000) to avoid system account noise
    awk -F: '
    $3 >= 1000 { count[$4]++; if (count[$4] == 1) groups[$4] = $1; else groups[$4] = groups[$4] "," $1 }
    END { for (gid in groups) { if (count[gid] > 1) print gid ":" groups[gid] } }
    ' /etc/passwd | while IFS=: read -r gid users; do
        add_finding "LOW" "Low" "Users" \
            "Human accounts share primary GID: $gid" \
            "Accounts:
 $users" \
            "Shared groups may be intentional but should be reviewed for lateral movement implications." \
            "Validate group ownership and access requirements." \
            "T1078.001"
    done
}

# ------------------------------------------------------------------------------
# Account Consistency
# ------------------------------------------------------------------------------
check_account_consistency() {
    sub_header "Account Database Consistency"

    if [[ -f /etc/shadow ]]; then
        while IFS=: read -r user _ uid _ _ home shell; do
            [[ "$uid" -lt 1000 ]] && continue
            if ! grep -q "^${user}:" /etc/shadow 2>/dev/null; then
                add_finding "MEDIUM" "Medium" "Users" \
                    "User exists in passwd but missing shadow entry: $user" \
                    "User: $user (UID: $uid)" \
                    "Authentication database inconsistency may indicate tampering or incomplete provisioning." \
                    "Verify account creation process and repair or disable invalid accounts." \
                    "T1078.001"
            fi
        done < /etc/passwd

        while IFS=: read -r user _; do
            if ! grep -q "^${user}:" /etc/passwd 2>/dev/null; then
                add_finding "HIGH" "High" "Users" \
                    "Shadow entry without passwd account: $user" \
                    "User exists in /etc/shadow but not /etc/passwd." \
                    "Orphaned authentication entries can indicate manual tampering or failed cleanup." \
                    "Investigate and remove orphan authentication entries." \
                    "T1078.001"
            fi
        done < /etc/shadow
    fi
}

# ------------------------------------------------------------------------------
# Shell & Home Anomalies
# ------------------------------------------------------------------------------
check_user_shells() {
    sub_header "Suspicious User Shells"
    local valid_shells=("/bin/bash" "/bin/sh" "/bin/zsh" "/bin/fish" "/usr/bin/bash" "/usr/bin/zsh" "/usr/bin/fish" "/usr/sbin/nologin" "/sbin/nologin" "/bin/false" "/usr/bin/false")

    while IFS=: read -r user _ uid _ _ home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ -z "$shell" ]] && continue

        local is_valid=0
        for vs in "${valid_shells[@]}"; do
            [[ "$shell" == "$vs" ]] && { is_valid=1; break; }
        done

        if [[ $is_valid -eq 1 ]]; then
            continue
        fi

        if [[ "$shell" == /tmp/* || "$shell" == /var/tmp/* || "$shell" == /dev/shm/* || "$shell" == /run/* || "$shell" == ~/.cache/* ]]; then
            add_finding "CRITICAL" "Critical" "Users" \
                "User shell located in writable directory: $user" \
                "Shell: $shell" \
                "Attackers place malicious binaries in temporary directories for persistence and easy updating." \
                "Investigate binary and disable the account if unauthorized." \
                "T1547.004,T1059.004"
        else
            add_finding "MEDIUM" "Medium" "Users" \
                "Unusual login shell assigned: $user" \
                "Shell: $shell" \
                "Non-standard shells should be verified to ensure they are legitimate applications." \
                "Verify shell purpose." \
                "T1036.004"
        fi
    done < /etc/passwd
}

check_user_home_anomalies() {
    sub_header "User Home Directory Analysis"
    while IFS=: read -r user _ uid _ _ home shell; do
        _is_human_user "$uid" "$shell" || continue
        [[ "$home" == "/" || "$home" == "/nonexistent" || -z "$home" ]] && continue

        if [[ ! -d "$home" ]]; then
            add_finding "LOW" "Low" "Users" \
                "User home directory missing: $user" \
                "Expected: $home" \
                "Missing home directories may indicate incomplete provisioning or manipulation." \
                "Verify account ownership." \
                "T1078.001"
            continue
        fi

        local perms
        perms=$(stat -c "%a" "$home" 2>/dev/null)
        if [[ "$perms" =~ [2367]$ ]]; then
            add_finding "HIGH" "High" "Users" \
                "World writable home directory: $user" \
                "Directory: $home
Permissions: $perms" \
                "World-writable homes allow attackers to plant .bashrc, .profile, or SSH config backdoors." \
                "Remove world-write permissions (chmod o-w $home)." \
                "T1222.001"
        fi

        # Check for hidden executables (limit depth to avoid massive scans)
        while IFS= read -r file; do
            [[ -z "$file" ]] && continue
            add_finding "MEDIUM" "Medium" "Users" \
                "Executable hidden file in user home: $user" \
                "File: $file" \
                "Hidden executables (.*) in home directories are a common malware and persistence technique." \
                "Validate file origin and remove if unauthorized." \
                "T1036.005,T1547.001"
        done < <(find "$home" -maxdepth 2 -type f -name ".*" -executable 2>/dev/null)
    done < /etc/passwd
}

# ------------------------------------------------------------------------------
# Password Analysis
# ------------------------------------------------------------------------------
check_password_states() {
    sub_header "Password State Analysis"
    while IFS=: read -r user password _; do
        [[ -z "$user" ]] && continue
        
        case "$password" in
            "")
                add_finding "CRITICAL" "Critical" "Users" \
                    "Account has EMPTY password field: $user" \
                    "Password field in /etc/shadow is completely empty (not locked, just blank)." \
                    "Allows completely passwordless authentication." \
                    "Set a password or lock the account immediately." \
                    "T1078.001"
                ;;
            "$user")
                add_finding "CRITICAL" "Critical" "Users" \
                    "Password field contains username: $user" \
                    "Shadow password field literally contains the username." \
                    "Indicates severe tampering or a broken authentication mechanism." \
                    "Reset password and investigate source of modification." \
                    "T1078.001"
                ;;
            "!"|"!!"|"*"|"!*"|"*LOCKED*")
                # Standard locked states, perfectly normal for system and locked human accounts
                ;;
        esac
    done < /etc/shadow
}

check_password_hash_algorithms() {
    sub_header "Password Hash Algorithm Analysis"
    while IFS=: read -r user hash _; do
        [[ -z "$hash" ]] || [[ "$hash" =~ ^[!*] ]] && continue
        
        local algo
        algo=$(echo "$hash" | awk -F'$' '{print $2}')

        case "$algo" in
            1)
                add_finding "HIGH" "High" "Users" \
                    "Weak MD5 password hash: $user" \
                    "Algorithm: MD5 crypt (\$1\$)" \
                    "MD5 is extremely fast to crack offline." \
                    "Force password change to SHA-512 (\$6\$)." \
                    "T1110.002"
                ;;
            5)
                add_finding "LOW" "Low" "Users" \
                    "SHA-256 password hash: $user" \
                    "Algorithm: SHA-256 crypt (\$5\$)" \
                    "Acceptable but SHA-512 is preferred." \
                    "Migrate to SHA-512 on next password change." \
                    ""
                ;;
            6)
                # Standard SHA-512, no action needed
                ;;
            2a|2b|2y)
                # bcrypt, secure
                ;;
            *)
                add_finding "INFO" "Low" "Users" \
                    "Unknown password hash format: $user" \
                    "Hash prefix: $algo" \
                    "Verify this is a valid and supported hashing algorithm for your PAM configuration." \
                    "" \
                    ""
                ;;
        esac
    done < /etc/shadow
}

check_password_age_policy() {
    sub_header "Password Aging Policy"
    command -v chage >/dev/null 2>&1 || return

    while IFS=: read -r user _ uid _ _ _ shell; do
        _is_human_user "$uid" "$shell" || continue

        local aging max_days never_expire
        aging=$(chage -l "$user" 2>/dev/null)
        max_days=$(echo "$aging" | awk -F: '/Maximum number of days/{print $2}' | tr -d ' ')
        never_expire=$(echo "$aging" | grep -i "Password expires.*never")

        if [[ "$max_days" == "99999" || -n "$never_expire" ]]; then
            add_finding "INFO" "Low" "Users" \
                "Password never expires: $user" \
                "Maximum days: $max_days" \
                "Unlimited password lifetime increases credential compromise risk." \
                "Apply organizational password rotation policy." \
                "T1078.001"
        fi
    done < /etc/passwd
}

check_expired_accounts() {
    sub_header "Expired User Accounts"
    command -v chage >/dev/null 2>&1 || return

    while IFS=: read -r user _ uid _ _ _ shell; do
        _is_human_user "$uid" "$shell" || continue

        local expiry_date_str expiry_epoch now_epoch
        expiry_date_str=$(chage -l "$user" 2>/dev/null | awk -F: '/Account expires/{print $2}' | sed 's/^[ \t]*//')
        
        [[ -z "$expiry_date_str" || "$expiry_date_str" == "never" ]] && continue

        if expiry_epoch=$(date -d "$expiry_date_str" +%s 2>/dev/null); then
            now_epoch=$(date +%s)
            if [[ "$now_epoch" -gt "$expiry_epoch" ]]; then
                add_finding "MEDIUM" "Medium" "Users" \
                    "User account is expired: $user" \
                    "Expired on: $expiry_date_str" \
                    "Expired active accounts can indicate broken processes or stale backdoors." \
                    "Disable or remove the account if no longer needed." \
                    "T1098"
            fi
        fi
    done < /etc/passwd
}

# ------------------------------------------------------------------------------
# Sudo Configuration
# ------------------------------------------------------------------------------
check_sudo_configuration() {
    sub_header "Sudo Configuration Analysis"
    local files=("/etc/sudoers")
    [[ -d /etc/sudoers.d ]] && while IFS= read -r f; do files+=("$f"); done < <(find /etc/sudoers.d -type f 2>/dev/null)

    for sudo_file in "${files[@]}"; do
        [[ ! -f "$sudo_file" ]] && continue
        local perms
        perms=$(stat -c "%a" "$sudo_file" 2>/dev/null)

        if [[ "$perms" != "440" ]]; then
            add_finding "HIGH" "High" "Users" \
                "Incorrect sudoers permissions: $sudo_file" \
                "Current: $perms (Expected: 440)" \
                "Writable sudoers files allow privilege escalation by modifying sudo rules." \
                "Run: sudo chmod 440 $sudo_file" \
                "T1548.003"
        fi

        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*# ]] || [[ -z "$line" ]] && continue

            if echo "$line" | grep -qi "NOPASSWD"; then
                add_finding "HIGH" "High" "Users" \
                    "NOPASSWD sudo rule detected" \
                    "File: $sudo_file
Rule: $line" \
                    "Passwordless sudo provides persistence and instant privilege escalation if the user account is compromised." \
                    "Restrict NOPASSWD to specific, necessary commands only." \
                    "T1548.003"
            fi

            # Match broad rules, safely exclude root
            if echo "$line" | grep -qE "^[^#].*ALL=\(ALL(:ALL)?\)[[:space:]]+ALL" && ! echo "$line" | grep -q "^root"; then
                add_finding "MEDIUM" "Medium" "Users" \
                    "Broad sudo privilege detected" \
                    "File: $sudo_file
Rule: $line" \
                    "Full sudo access increases impact of account compromise." \
                    "Restrict administrative commands by role." \
                    "T1548.003"
            fi

            # Evasion check: Dangerous wildcards in sudo (e.g., /usr/bin/v* or /bin/*)
            if echo "$line" | grep -qE '\(/[a-z]*(\*|\?|[a-zA-Z]\*)' | grep -v "^#"; then
                 add_finding "HIGH" "High" "Users" \
                    "Sudo rule uses wildcard for executable path" \
                    "File: $sudo_file
Rule: $line" \
                    "Wildcards in sudo paths can be abused to run unintended binaries (e.g., via symlink creation in allowed directories)." \
                    "Use exact binary paths in sudoers." \
                    "T1548.003"
            fi

        done < "$sudo_file"
    done
}

# ------------------------------------------------------------------------------
# Persistence Mechanisms
# ------------------------------------------------------------------------------
check_ld_preload() {
    sub_header "LD_PRELOAD Persistence"
    local preload="/etc/ld.so.preload"
    [[ ! -f "$preload" ]] && return

    local entries
    entries=$(grep -v "^[[:space:]]*#" "$preload" 2>/dev/null | sed '/^$/d')
    [[ -z "$entries" ]] && return

    add_finding "CRITICAL" "Critical" "Users" \
        "Active LD_PRELOAD persistence detected" \
        "File: $preload
Entries:
 $entries" \
        "Forces the dynamic linker to load attacker-controlled libraries into ALL processes, enabling trivial code execution and hooking." \
        "Validate every referenced library, remove unauthorized entries, and reboot." \
        "T1574.006"
}

check_pam_configuration() {
    sub_header "PAM Configuration Analysis"
    [[ ! -d /etc/pam.d ]] && return

    while IFS= read -r pamfile; do
        [[ ! -f "$pamfile" ]] && continue

        # Check for symlinks pointing outside standard paths (evasion technique)
        if [[ -L "$pamfile" ]]; then
            local target
            target=$(readlink -f "$pamfile")
            if [[ "$target" != /etc/pam.d/* && "$target" != /usr/share/pam-configs/* ]]; then
                add_finding "CRITICAL" "Critical" "Users" \
                    "PAM config is a suspicious symlink: $pamfile" \
                    "Points to: $target" \
                    "PAM symlinks to external files can load unauthorized authentication modules." \
                    "Remove symlink and restore standard PAM configuration." \
                    "T1574.001"
                continue
            fi
        fi

        if grep -Eq "pam_exec|pam_python|pam_permit" "$pamfile" 2>/dev/null; then
            add_finding "HIGH" "High" "Users" \
                "Suspicious PAM execution module detected" \
                "File: $pamfile
 $(grep -E "pam_exec|pam_python|pam_permit" "$pamfile")" \
                "PAM modules can execute arbitrary code during authentication (before/after password check)." \
                "Verify module source and configuration." \
                "T1548.003"
        fi

        if grep -Eq "pam_unix.*nullok" "$pamfile" 2>/dev/null; then
            add_finding "MEDIUM" "Medium" "Users" \
                "PAM allows empty passwords" \
                "File: $pamfile" \
                "nullok permits authentication without passwords if the hash is empty." \
                "Remove nullok unless explicitly required." \
                "T1078.001"
        fi
    done < <(find /etc/pam.d -type f -o -type l 2>/dev/null)
}

# ------------------------------------------------------------------------------
# SSH Configuration & Keys
# ------------------------------------------------------------------------------
check_ssh_configuration() {
    sub_header "SSH Server Configuration"
    command -v sshd >/dev/null 2>&1 || return

    local effective_config
    effective_config=$(sshd -T 2>/dev/null)
    [[ -z "$effective_config" ]] && return

    if echo "$effective_config" | grep -qi "^permitrootlogin yes"; then
        add_finding "HIGH" "High" "Users" \
            "SSH root login enabled" \
            "Effective config: PermitRootLogin yes" \
            "Direct root SSH access is a primary target for brute-force attacks." \
            "Disable root SSH login and use sudo." \
            "T1021.004,T1078.001"
    fi

    if echo "$effective_config" | grep -qi "^permitemptypasswords yes"; then
        add_finding "CRITICAL" "Critical" "Users" \
            "SSH empty password authentication enabled" \
            "PermitEmptyPasswords yes" \
            "Allows login without any password." \
            "Disable immediately." \
            "T1021.004,T1078.001"
    fi

    if echo "$effective_config" | grep -qi "^permituserenvironment yes"; then
        add_finding "MEDIUM" "Medium" "Users" \
            "SSH user environment enabled" \
            "PermitUserEnvironment yes" \
            "Allows attackers to pass environment variables (like LD_PRELOAD) over SSH." \
            "Disable unless explicitly required." \
            "T1574.006"
    fi
}

check_authorized_keys() {
    sub_header "SSH Authorized Keys Analysis"
    while IFS=: read -r user _ uid _ _ home shell; do
        _is_human_user "$uid" "$shell" || continue
        [[ -z "$home" || ! -d "$home" ]] && continue
        
        local keyfile="$home/.ssh/authorized_keys"
        [[ ! -f "$keyfile" ]] && continue

        # Check directory permissions
        local ssh_dir="$home/.ssh"
        if [[ -d "$ssh_dir" ]]; then
            local dir_perms
            dir_perms=$(stat -c "%a" "$ssh_dir" 2>/dev/null)
            if [[ "$dir_perms" != "700" ]]; then
                add_finding "MEDIUM" "Medium" "Users" \
                    "SSH directory has weak permissions: $user" \
                    "Dir: $ssh_dir ($dir_perms)" \
                    "SSH will refuse to use keys if permissions are too open, but it also indicates misconfiguration." \
                    "Set permissions to 700." \
                    "T1098.004"
            fi
        fi

        local perms
        perms=$(stat -c "%a" "$keyfile" 2>/dev/null)
        if [[ "$perms" != "600" ]]; then
            add_finding "MEDIUM" "Medium" "Users" \
                "Unsafe SSH authorized_keys permissions: $user" \
                "File: $keyfile ($perms)" \
                "Loose permissions allow unauthorized modification of SSH keys." \
                "Set permissions to 600." \
                "T1098.004"
        fi

        while IFS= read -r keyline; do
            [[ "$keyline" =~ ^[[:space:]]*# ]] || [[ -z "$keyline" ]] && continue

            if echo "$keyline" | grep -q "command="; then
                add_finding "HIGH" "High" "Users" \
                    "SSH key with forced command detected" \
                    "User: $user
 $keyline" \
                    "Forced commands can provide persistent backdoors or restricted shells." \
                    "Verify key owner and command legitimacy." \
                    "T1098.004,T1053.003"
            fi

            if echo "$keyline" | grep -q "^ssh-dss"; then
                add_finding "MEDIUM" "Medium" "Users" \
                    "Deprecated SSH DSA key detected" \
                    "User: $user" \
                    "DSA keys are insecure and disabled by default in modern OpenSSH." \
                    "Replace with Ed25519 or RSA keys." \
                    "T1078.001"
            fi
        done < "$keyfile"
    done < /etc/passwd
}

# ------------------------------------------------------------------------------
# Capabilities, Binaries, and File Integrity
# ------------------------------------------------------------------------------
check_linux_capabilities() {
    sub_header "Linux File Capabilities Analysis"
    command -v getcap >/dev/null 2>&1 || return

    local suspicious_caps=("cap_setuid" "cap_setgid" "cap_sys_admin" "cap_dac_override" "cap_dac_read_search" "cap_sys_ptrace")
    local scan_dirs=("/usr/bin" "/usr/sbin" "/bin" "/sbin" "/usr/local/bin" "/usr/local/sbin" "/opt")

    for dir in "${scan_dirs[@]}"; do
        [[ -d "$dir" ]] || continue
        while IFS= read -r line; do
            [[ -z "$line" ]] && continue
            for cap in "${suspicious_caps[@]}"; do
                if echo "$line" | grep -qi "$cap"; then
                    add_finding "HIGH" "High" "Users" \
                        "Suspicious Linux capability detected" \
                        "$line" \
                        "Capabilities can provide direct privilege escalation bypassing standard sudo/root requirements." \
                        "Verify whether this capability is required and remove if unauthorized." \
                        "T1548.001"
                    break
                fi
            done
        done < <(getcap -r "$dir" 2>/dev/null)
    done
}

check_authentication_binary_integrity() {
    sub_header "Authentication Binary Integrity"
    local binaries=("/usr/bin/passwd" "/usr/bin/su" "/usr/bin/sudo" "/usr/bin/login" "/bin/login")

    for binary in "${binaries[@]}"; do
        [[ ! -e "$binary" ]] && continue
        local owner perms
        owner=$(stat -c "%U:%G" "$binary" 2>/dev/null)
        perms=$(stat -c "%a" "$binary" 2>/dev/null)

        if [[ "$owner" != "root:root" ]]; then
            add_finding "CRITICAL" "Critical" "Users" \
                "Authentication binary ownership anomaly" \
                "Binary: $binary
Owner: $owner" \
                "Non-root owned auth binaries are a guaranteed sign of rootkit or tampering." \
                "Restore ownership immediately from trusted package manager." \
                "T1036.004,T1547.001"
        fi

        if [[ "$perms" != "4755" && "$perms" != "0755" ]] && [[ "$binary" == *"/passwd" || "$binary" == *"/su" ]]; then
             add_finding "HIGH" "High" "Users" \
                "Authentication binary has unexpected permissions" \
                "Binary: $binary
Permissions: $perms" \
                "Modified permissions may break expected security boundaries." \
                "Restore package defaults." \
                "T1548.001"
        fi
    done
}

check_package_integrity() {
    sub_header "Authentication Package Integrity"
    
    if command -v rpm >/dev/null 2>&1; then
        local rpm_result
        rpm_result=$(rpm -V passwd shadow-utils sudo coreutils 2>/dev/null)
        if [[ -n "$rpm_result" ]]; then
            add_finding "HIGH" "High" "Users" \
                "RPM package integrity failure" \
                "$rpm_result" \
                "Critical system binaries or configs have been modified outside of package manager." \
                "Reinstall packages immediately: sudo rpm --reinstall <package>" \
                "T1036.004"
        fi
    elif command -v debsums >/dev/null 2>&1; then
        local deb_result
        deb_result=$(debsums -s passwd login sudo libpam-modules 2>/dev/null)
        if [[ -n "$deb_result" ]]; then
            add_finding "HIGH" "High" "Users" \
                "Debian package integrity failure" \
                "$deb_result" \
                "Critical system binaries or configs have been modified." \
                "Reinstall packages: sudo apt install --reinstall <package>" \
                "T1036.004"
        fi
    fi
}

check_immutable_auth_files() {
    sub_header "Immutable Authentication Files"
    command -v lsattr >/dev/null 2>&1 || return

    local files=("/etc/passwd" "/etc/shadow" "/etc/group" "/etc/gshadow" "/etc/sudoers")
    for file in "${files[@]}"; do
        [[ ! -e "$file" ]] && continue
        local attrs
        attrs=$(lsattr "$file" 2>/dev/null | awk '{print $1}')
        if echo "$attrs" | grep -q "i"; then
            add_finding "INFO" "Medium" "Users" \
                "Authentication file has immutable flag: $file" \
                "Attributes: $attrs" \
                "This is often intentional hardening, BUT attackers also use it to prevent admins from cleaning up backdoors (e.g., removing injected UID 0 accounts)." \
                "Verify who set this flag and when. Remove with: sudo chattr -i $file" \
                "T1222.002"
        fi
    done
}

check_authentication_file_changes() {
    sub_header "Recent Authentication File Changes"
    local files=("/etc/passwd" "/etc/shadow" "/etc/group" "/etc/gshadow" "/etc/sudoers")
    local now
    now=$(date +%s)

    for file in "${files[@]}"; do
        [[ ! -f "$file" ]] && continue
        local mtime age hours
        mtime=$(stat -c "%Y" "$file" 2>/dev/null)
        [[ -z "$mtime" ]] && continue
        age=$((now - mtime))
        
        if [[ "$age" -lt 86400 ]]; then
            hours=$((age / 3600))
            add_finding "MEDIUM" "Medium" "Users" \
                "Authentication file modified in last 24h" \
                "File: $file
Modified: $hours hours ago" \
                "Unexpected changes to auth databases may indicate active account manipulation or backdoor insertion." \
                "Verify change authorization and audit logs." \
                "T1098"
        fi
    done
}

export -f scan_users
