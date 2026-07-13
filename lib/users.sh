#!/usr/bin/env bash
# ==============================================================================
# ULTH Users Module
# ==============================================================================
# Checks for suspicious user accounts, password states, and SSH configs
# ==============================================================================

# Exported entry point called by ulth
scan_users() {
  section_header "Users and Authentication"
  # Ensure required files are readable; if not, skip that sub-check
  if [[ -r /etc/passwd ]]; then
    check_uid_zero_accounts
    check_duplicate_uids
    check_duplicate_gids
    check_users_without_home
  else
    warn "/etc/passwd not readable — skipping user account checks"
  fi

  if [[ -r /etc/shadow ]]; then
    check_empty_passwords
    check_locked_accounts
  else
    warn "/etc/shadow not readable — skipping password state checks"
  fi

  check_sudoers
  check_ssh_authorized_keys
  check_recent_logins
}

# -----------------------------------------------------------------------------
# Sub-checks
# -----------------------------------------------------------------------------

check_uid_zero_accounts() {
  sub_header "UID 0 Accounts"
  # Non-root UID 0 is a critical backdoor indicator
  while IFS=: read -r user _ uid _ _ home _; do
    if [[ "${uid}" -eq 0 ]]; then
      if [[ "${user}" != "root" ]]; then
        if ! is_whitelisted_user "${user}"; then
          add_finding "CRITICAL" "Critical" "Users" \
            "Non-root account with UID 0: ${user}" \
            "Account '${user}' has UID 0." \
            "UID 0 bypass; non-root UID 0 is often used to maintain backdoor access." \
            "Immediately investigate this account. If unauthorized, lock or remove it and audit recent logins." \
            "T1078.002"
        else
          debug "Whitelisted UID 0 account: ${user}"
        fi
      else
        debug "Standard root account present"
      fi
    fi
  done < /etc/passwd
}

check_duplicate_uids() {
  sub_header "Duplicate UIDs"
  local dup_uids
  dup_uids="$(awk -F: '{print $3}' /etc/passwd 2>/dev/null | sort -n | uniq -d)" || true
  local uid
  for uid in ${dup_uids}; do
    local accounts
    accounts="$(awk -F: -v u="${uid}" '$3 == u {print $1}' /etc/passwd 2>/dev/null)" || true
    add_finding "HIGH" "High" "Users" \
      "Duplicate UID detected: ${uid}" \
      "UID ${uid} is shared by multiple accounts: ${accounts}" \
      "Shared UIDs can lead to permission confusion and unintended access." \
      "Review accounts with UID ${uid} and ensure this is intentional. Normalize UIDs if needed." \
      "T1078.001"
  done
}

check_duplicate_gids() {
  sub_header "Duplicate GIDs"
  local dup_gids
  dup_gids="$(awk -F: '{print $4}' /etc/passwd 2>/dev/null | sort -n | uniq -d)" || true
  local gid
  for gid in ${dup_gids}; do
    local accounts
    accounts="$(awk -F: -v g="${gid}" '$4 == g {print $1}' /etc/passwd 2>/dev/null)" || true
    add_finding "MEDIUM" "Medium" "Users" \
      "Duplicate GID detected: ${gid}" \
      "GID ${gid} is shared by multiple accounts: ${accounts}" \
      "Duplicate GIDs are unusual and may indicate misconfiguration or tampering." \
      "Verify this GID sharing is intentional and aligns with your role-based access model." \
      "T1078.001"
  done
}

check_users_without_home() {
  sub_header "Users Without Valid Home"
  while IFS=: read -r user _ uid _ _ home _; do
    if [[ "${uid}" -ge 1000 ]]; then
      if [[ ! -d "${home}" && "${home}" != "/nonexistent" && "${home}" != "/" ]]; then
        add_finding "MEDIUM" "Medium" "Users" \
          "User with non-existent home directory: ${user} (UID ${uid})" \
          "Home '${home}' does not exist." \
          "Legitimate users typically have a home directory. Missing homes can indicate tampering or incomplete provisioning." \
          "Verify this account is legitimate and restore or disable it if not." \
          "T1078.001"
      fi
      # User in passwd but not in shadow (if shadow exists)
      if [[ -f /etc/shadow ]] && ! grep -q "^${user}:" /etc/shadow 2>/dev/null; then
        add_finding "MEDIUM" "Medium" "Users" \
          "User ${user} (UID ${uid}) exists in passwd but not in shadow" \
          "Shadow entry missing." \
          "This can lead to inconsistent authentication behavior or policy bypass." \
          "Ensure the account is properly provisioned across passwd/shadow or disable it." \
          "T1078.001"
      fi
    fi
  done < /etc/passwd
}

check_empty_passwords() {
  sub_header "Empty or Disabled Passwords"
  local empty_pass
  empty_pass="$(awk -F: '($2 == "" || $2 == "!") {print $1}' /etc/shadow 2>/dev/null)" || true
  local user
  for user in ${empty_pass}; do
    if [[ "${user}" == "root" ]]; then
      add_finding "CRITICAL" "Critical" "Users" \
        "Root account has empty or disabled password" \
        "Password field is empty or '!' in /etc/shadow for root." \
        "Direct root login with no password is a critical risk." \
        "Set a strong password for root or lock root login and use sudo only." \
        "T1078.001"
    else
      add_finding "HIGH" "High" "Users" \
        "Account with empty or disabled password: ${user}" \
        "Password field is empty or '!' in /etc/shadow for '${user}'." \
        "Account may be used for passwordless access or is misconfigured." \
        "Set a password or lock the account if interactive login is not needed." \
        "T1078.001"
    fi
  done
}

check_locked_accounts() {
  sub_header "Locked Accounts"
  local locked
  locked="$(awk -F: '$2 ~ /^[!*]/ {print $1}' /etc/shadow 2>/dev/null)" || true
  local count=0
  local u
  for u in ${locked}; do
    ((count++)) || true
  done
  debug "Locked accounts detected: ${count}"
}

check_sudoers() {
  sub_header "Sudoers Configuration"
  local sudoers_dirs=("/etc/sudoers" "/etc/sudoers.d/")
  local item
  for item in "${sudoers_dirs[@]}"; do
    [[ -e "${item}" ]] || continue

    # NOPASSWD rules
    if grep -rqE 'NOPASSWD|!authenticate' "${item}" 2>/dev/null; then
      local nopw
      nopw="$(grep -rE 'NOPASSWD|!authenticate' "${item}" 2>/dev/null | head -5)" || true
      add_finding "HIGH" "High" "Users" \
        "NOPASSWD sudo rule found" \
        "${nopw}" \
        "Passwordless sudo can allow lateral movement and privilege escalation." \
        "Restrict NOPASSWD to specific commands and users only." \
        "T1548.003"
    fi

    # Overly broad sudo privileges
    if grep -rE 'ALL\s*=\s*\(ALL\)\s*ALL' "${item}" 2>/dev/null | grep -v '^#' >/dev/null 2>&1; then
      local broad
      broad="$(grep -rE 'ALL\s*=\s*\(ALL\)\s*ALL' "${item}" 2>/dev/null | grep -v '^#' | head -5)" || true
      add_finding "MEDIUM" "Medium" "Users" \
        "Broad sudo privilege found" \
        "${broad}" \
        "ALL=(ALL) ALL grants full root privileges without command restrictions." \
        "Limit sudo to specific commands per user/role." \
        "T1548.003"
    fi

    # File permissions (skip if it's a directory)
    if [[ -f "${item}" ]]; then
      local perms
      perms="$(stat -c '%a' "${item}" 2>/dev/null || stat -f '%Lp' "${item}" 2>/dev/null || echo "unknown")" || true
      if [[ "${perms}" != "0440" && "${perms}" != "unknown" ]]; then
        add_finding "HIGH" "High" "Users" \
          "Sudoers file has non-standard permissions: ${perms} (${item})" \
          "Permissions should be 0440 (read-only by root/group)." \
          "Loose permissions on sudoers can allow unauthorized edits." \
          "Run: sudo chmod 0440 ${item}" \
          "T1548.003"
      fi
    fi
  done

  # sudoers.d directory permissions
  if [[ -d /etc/sudoers.d ]]; then
    local dir_perms
    dir_perms="$(stat -c '%a' /etc/sudoers.d 2>/dev/null || stat -f '%Lp' /etc/sudoers.d 2>/dev/null || echo "unknown")" || true
    if [[ "${dir_perms}" != "0750" && "${dir_perms}" != "0755" && "${dir_perms}" != "unknown" ]]; then
      add_finding "MEDIUM" "Medium" "Users" \
        "sudoers.d directory has non-standard permissions: ${dir_perms}" \
        "Recommended permissions are 0750 or 0755." \
        "Misconfigured permissions could allow unauthorized drop-ins." \
        "Run: sudo chmod 0750 /etc/sudoers.d" \
        "T1548.003"
    fi
  fi
}

check_ssh_authorized_keys() {
  sub_header "SSH Authorized Keys"
  local key_dirs=()
  # Collect user home .ssh dirs for UID >= 1000
  while IFS=: read -r user _ uid _ _ home _; do
    if [[ "${uid}" -ge 1000 && -d "${home}/.ssh" ]]; then
      key_dirs+=("${home}/.ssh")
    fi
  done < /etc/passwd
  # Include root
  [[ -d /root/.ssh ]] && key_dirs+=("/root/.ssh")

  local dir
  for dir in "${key_dirs[@]}"; do
    local keyfile
    for keyfile in "${dir}"/authorized_keys "${dir}"/authorized_keys2; do
      [[ -f "${keyfile}" ]] || continue

      local key_count
      key_count="$(grep -cE 'ssh-(rsa|ed25519|ecdsa|dss)' "${keyfile}" 2>/dev/null)" || key_count=0
      debug "Keys in ${keyfile}: ${key_count}"

      # Check permissions
      local key_perms
      key_perms="$(stat -c '%a' "${keyfile}" 2>/dev/null || stat -f '%Lp' "${keyfile}" 2>/dev/null || echo "unknown")" || true
      if [[ "${key_perms}" != "0600" && "${key_perms}" != "0644" && "${key_perms}" != "unknown" ]]; then
        add_finding "MEDIUM" "Medium" "Users" \
          "SSH authorized_keys permissions too open: ${key_perms} (${keyfile})" \
          "Recommended permissions: 0600." \
          "Open permissions can allow unauthorized key addition or read." \
          "Run: sudo chmod 600 ${keyfile} && sudo chown $(stat -c '%U:%G' ${keyfile}) ${keyfile}" \
          "T1078.001"
      fi

      # Check for very short RSA keys (weak) and deprecated DSA
      local key_type key_data
      while IFS= read -r line; do
        [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
        key_type="$(echo "${line}" | awk '{print $1}')"
        key_data="$(echo "${line}" | awk '{print $2}')"
        case "${key_type}" in
          ssh-rsa)
            local key_len="${#key_data}"
            if [[ "${key_len}" -lt 300 ]]; then
              add_finding "MEDIUM" "Medium" "Users" \
                "Weak RSA key in ${keyfile}" \
                "Key length appears to be less than 2048 bits." \
                "Short RSA keys are vulnerable and may be legacy." \
                "Replace with an Ed25519 or 4096-bit RSA key." \
                "T1078.001"
            fi
            ;;
          ssh-dss)
            add_finding "MEDIUM" "Medium" "Users" \
              "Deprecated DSA key in ${keyfile}" \
              "DSA is deprecated due to weaknesses." \
              "DSA keys should not be used." \
              "Replace with Ed25519 or RSA and remove the DSA key." \
              "T1078.001"
            ;;
        esac
      done < "${keyfile}"
    done
  done
}

check_recent_logins() {
  sub_header "Recent User Activity"
  if cmd_exists last; then
    local recent
    recent="$(last -20 -w 2>/dev/null)" || true
    if [[ -n "${recent}" ]]; then
      debug "Recent logins collected ($(echo "${recent}" | wc -l) lines)"
    fi
  else
    debug "last command not available; skipping recent logins"
  fi

  if cmd_exists lastlog; then
    local never_logged
    never_logged="$(lastlog 2>/dev/null | grep 'Never logged in' | awk '{print $1}')" || true
    local u
    for u in ${never_logged}; do
      local uid
      uid="$(id -u "${u}" 2>/dev/null)" || continue
      if [[ "${uid}" -ge 1000 ]]; then
        add_finding "LOW" "Low" "Users" \
          "User ${u} (UID ${uid}) has never logged in" \
          "This could be a service or dormant account." \
          "Verify this account is needed and disable it if not." \
          "T1078.001"
      fi
    done
  fi
}

# Export the entry point
export -f scan_users
