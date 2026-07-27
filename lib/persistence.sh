#!/usr/bin/env bash
# ==============================================================================
# ULTH Persistence Module
# ==============================================================================
# Checks cron, systemd services/timers, init scripts, profile/rc files,
# LD_PRELOAD, ldconfig, PAM, udev, tmpfiles.d, sysctl, and initramfs hooks.
# ==============================================================================

scan_persistence() {
  section_header "Persistence Mechanisms"
  check_cron_persistence
  check_systemd_services
  check_systemd_timers
  check_systemd_generators
  check_systemd_user_services
  check_rc_local
  check_init_scripts
  check_profile_scripts
  check_user_shell_rc
  check_ld_so_preload
  check_ldconfig
  check_pam_modules
  check_networkmanager_dispatcher
  check_udev_rules
  check_modules_load
  check_tmpfiles_d
  check_sysctl_d
  check_initramfs_hooks
}

# -----------------------------------------------------------------------------
# Helper: suspicious content pattern
# -----------------------------------------------------------------------------
_persistence_patterns='(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo|Reverse|shell|/tmp/|/dev/shm/)'

check_cron_persistence() {
  sub_header "Cron Jobs"
  local cron_dirs=("/etc/cron.d" "/etc/cron.daily" "/etc/cron.hourly" "/etc/cron.weekly" "/etc/cron.monthly" "/var/spool/cron/crontabs")
  local dir
  for dir in "${cron_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    local file
    while IFS= read -r -d '' file; do
      [[ -z "${file}" ]] && continue
      # Skip known system placeholders
      case "$(basename "${file}")" in
        .placeholder|0anacron|sysstat|logrotate|mdadm|raid-check|cups) continue ;;
      esac
      # If this exact cron path is whitelisted as safe, skip content checks
      if [[ -f "${ULTH_SCRIPT_DIR}/rules/whitelist.conf" ]]; then
        if grep -qxF "${file}" "${ULTH_SCRIPT_DIR}/rules/whitelist.conf" 2>/dev/null; then
          debug "Whitelisted cron path (skipping content checks): ${file}"
          continue
        fi
      fi
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      [[ -z "${content}" ]] && continue
      if echo "${content}" | grep -qiE "${_persistence_patterns}"; then
        local snippet
        snippet="$(echo "${content}" | grep -iE "${_persistence_patterns}" | head -5)" || true
        add_finding "CRITICAL" "High" "Persistence" \
          "Suspicious cron job detected" \
          "File: ${file}\nSnippet:\n${snippet}" \
          "Cron jobs with download/execute or shell redirection are common persistence vectors." \
          "Remove unauthorized jobs immediately. Verify authorized jobs and restrict write access to cron directories." \
          "T1053.003"
      fi
      # World/group-writable cron file
      if [[ -w "${file}" ]]; then
        add_finding "HIGH" "High" "Persistence" \
          "World/group writable cron file: ${file}" \
          "Writable cron files can be modified by unauthorized users to gain persistence." \
          "Restrict permissions to root:root 0600 or 0644 as appropriate and limit write access." \
          "T1053.003"
      fi
    done < <(find "${dir}" -type f -print0 2>/dev/null)
  done
}

check_systemd_services() {
  sub_header "Systemd Services"
  cmd_exists systemctl || { debug "systemctl not available"; return 0; }
  local svc
  while IFS= read -r svc; do
    [[ -z "${svc}" ]] && continue
    local svc_file
    svc_file="$(systemctl show "${svc}" -p FragmentPath --value 2>/dev/null)" || continue
    [[ -z "${svc_file}" || ! -f "${svc_file}" ]] && continue
    # Skip unit files under /lib or /usr/lib (distro packages) when checking content
    # Only inspect custom units under /etc/systemd/system
    if [[ "${svc_file}" != /etc/systemd/* ]]; then
      continue
    fi
    local content
    content="$(cat "${svc_file}" 2>/dev/null)" || continue
    if echo "${content}" | grep -qiE "${_persistence_patterns}"; then
      local exec_lines
      exec_lines="$(echo "${content}" | grep -iE '(ExecStart|ExecReload)') " || true
      add_finding "CRITICAL" "High" "Persistence" \
        "Suspicious systemd service: ${svc}" \
        "File: ${svc_file}\n${exec_lines}" \
        "Systemd services are a powerful persistence mechanism. Suspicious content often indicates a backdoor." \
        "Immediately investigate this service. If unauthorized, disable it and remove the unit file." \
        "T1543.002"
    fi
    # Missing ExecStart executable
    if echo "${content}" | grep -qE 'ExecStart=' 2>/dev/null; then
      local exec_cmd
      exec_cmd="$(echo "${content}" | grep '^ExecStart=' | head -1 | sed 's/ExecStart=//' | awk '{print $1}')"
      if [[ -n "${exec_cmd}" && ! -x "${exec_cmd}" ]]; then
        add_finding "MEDIUM" "Medium" "Persistence" \
          "Systemd service references missing executable: ${svc}" \
          "ExecStart: ${exec_cmd}" \
          "This can cause the service to fail or be replaced maliciously." \
          "Verify the service configuration and reinstall the package if necessary." \
          "T1543.002"
      fi
    fi
  done < <(systemctl list-unit-files --type=service --all --no-legend 2>/dev/null | awk '{print $1}')
}

check_systemd_timers() {
  sub_header "Systemd Timers"
  cmd_exists systemctl || return 0
  local timer
  while IFS= read -r timer; do
    [[ -z "${timer}" ]] && continue
    local timer_file
    timer_file="$(systemctl show "${timer}" -p FragmentPath --value 2>/dev/null)" || continue
    [[ -z "${timer_file}" || ! -f "${timer_file}" ]] && continue
    if [[ "${timer_file}" != /etc/systemd/* ]]; then
      continue
    fi
    local content
    content="$(cat "${timer_file}" 2>/dev/null)" || continue
    if echo "${content}" | grep -qiE "${_persistence_patterns}"; then
      add_finding "HIGH" "High" "Persistence" \
        "Suspicious systemd timer: ${timer}" \
        "File: ${timer_file}" \
        "Timers can schedule regular execution of malicious payloads." \
        "Investigate the timer and its associated service." \
        "T1053.003"
    fi
  done < <(systemctl list-timers --all --no-legend 2>/dev/null | awk '{print $NF}')
}

check_systemd_generators() {
  sub_header "Systemd Generators"
  local gen_dirs=("/etc/systemd/system-generators" "/run/systemd/system-generators" "/usr/local/lib/systemd/system-generators")
  local dir
  for dir in "${gen_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    local file
    while IFS= read -r -d '' file; do
      add_finding "HIGH" "High" "Persistence" \
        "Custom systemd generator found: ${file}" \
        "Generators run at early boot and can create units dynamically." \
        "Verify this generator is authorized and signed. Remove if unknown." \
        "T1543.002"
    done < <(find "${dir}" -type f -print0 2>/dev/null)
  done
}

check_systemd_user_services() {
  sub_header "Systemd User Services"
  local user_svc_dirs=()
  while IFS=: read -r user _ uid _ _ home _; do
    if [[ "${uid}" -ge 1000 && -d "${home}/.config/systemd/user" ]]; then
      user_svc_dirs+=("${home}/.config/systemd/user")
    fi
  done < /etc/passwd
  local dir
  for dir in "${user_svc_dirs[@]}"; do
    local file
    while IFS= read -r -d '' file; do
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE "${_persistence_patterns}"; then
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious user systemd service: ${file}" \
          "User services run at login and can maintain persistence." \
          "Investigate this user service and the user account." \
          "T1543.002,T1547.001"
      fi
    done < <(find "${dir}" -name '*.service' -type f -print0 2>/dev/null)
  done
}

check_rc_local() {
  sub_header "RC Local"
  local rc_files=("/etc/rc.local" "/etc/rc.d/rc.local")
  local file
  for file in "${rc_files[@]}"; do
    [[ -f "${file}" ]] || continue
    local content
    content="$(cat "${file}" 2>/dev/null)" || continue
    if echo "${content}" | grep -qiE "${_persistence_patterns}"; then
      local snippet
      snippet="$(echo "${content}" | grep -iE "${_persistence_patterns}" | head -5)" || true
      add_finding "CRITICAL" "High" "Persistence" \
        "Suspicious content in ${file}" \
        "${snippet}" \
        "rc.local runs at the end of boot and is a classic persistence location." \
        "Remove unauthorized lines and restrict file permissions." \
        "T1037.004"
    fi
  done
}

check_init_scripts() {
  sub_header "Init Scripts"
  local init_dirs=("/etc/init.d" "/etc/rc.d" "/etc/rc.d/init.d")
  local dir
  for dir in "${init_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    local file
    while IFS= read -r -d '' file; do
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE "${_persistence_patterns}"; then
        local snippet
        snippet="$(echo "${content}" | grep -iE "${_persistence_patterns}" | head -3)" || true
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious init script: ${file}" \
          "${snippet}" \
          "Init scripts run at boot and can establish persistence." \
          "Investigate and remove unauthorized scripts." \
          "T1037.004"
      fi
    done < <(find "${dir}" -type f -print0 2>/dev/null)
  done
}

check_profile_scripts() {
  sub_header "Profile Scripts"
  local profile_files=("/etc/profile" "/etc/profile.d/*.sh" "/etc/bash.bashrc" "/etc/zsh/zshrc" "/etc/zshrc")
  local pattern
  for pattern in "${profile_files[@]}"; do
    for file in ${pattern}; do
      [[ -f "${file}" ]] || continue
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo|eval |export.*PATH.*tmp)'; then
        local snippet
        snippet="$(echo "${content}" | grep -iE '(curl|wget|bash|nc|base64|eval)' | head -3)" || true
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious content in profile script: ${file}" \
          "${snippet}" \
          "Profile scripts run for every interactive login and are powerful persistence hooks." \
          "Remove unauthorized lines. Restrict write access to these files." \
          "T1546.004"
      fi
    done
  done
}

check_user_shell_rc() {
  sub_header "User Shell RC Files"
  while IFS=: read -r user _ uid _ _ home _; do
    [[ "${uid}" -lt 1000 || ! -d "${home}" ]] && continue
    for rcfile in ".bashrc" ".zshrc" ".bash_profile" ".profile" ".kshrc" ".cshrc" ".tcshrc"; do
      local file="${home}/${rcfile}"
      [[ -f "${file}" ]] || continue
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo|eval |alias.*ssh|HISTFILE=/dev)'; then
        local snippet
        snippet="$(echo "${content}" | grep -iE '(curl|wget|bash|nc|base64|eval|alias|HISTFILE)' | head -3)" || true
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious content in user RC: ${file} (user: ${user})" \
          "${snippet}" \
          "User shell RC files are executed on login and are common persistence targets." \
          "Remove unauthorized lines. Investigate how they were introduced." \
          "T1546.004"
      fi
    done
  done < /etc/passwd
}

check_ld_so_preload() {
  sub_header "LD.SO.PRELOAD"
  local preload_file="/etc/ld.so.preload"
  [[ -f "${preload_file}" ]] || return 0
  local line
  while IFS= read -r line; do
    [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
    add_finding "CRITICAL" "Critical" "Persistence" \
      "LD_PRELOAD library in ${preload_file}: ${line}" \
      "LD_PRELOAD hijacks library loads and is a common rootkit technique." \
      "This is a critical indicator. Investigate immediately and remove unauthorized entries." \
      "T1574.006"
  done < "${preload_file}"
}

check_ldconfig() {
  sub_header "Ldconfig Configuration"
  local ld_dirs=("/etc/ld.so.conf" "/etc/ld.so.conf.d")
  local item
  for item in "${ld_dirs[@]}"; do
    [[ -e "${item}" ]] || continue
    if [[ -f "${item}" ]]; then
      if grep -qE '/tmp/|/dev/shm/|/var/tmp/' "${item}" 2>/dev/null; then
        add_finding "CRITICAL" "High" "Persistence" \
          "Ldconfig includes writable directory: ${item}" \
          "Including writable paths in ldconfig can lead to library hijacking." \
          "Remove writable directories from ldconfig configuration." \
          "T1574.006"
      fi
    elif [[ -d "${item}" ]]; then
      local file
      while IFS= read -r -d '' file; do
        if grep -qE '/tmp/|/dev/shm/|/var/tmp/' "${file}" 2>/dev/null; then
          add_finding "CRITICAL" "High" "Persistence" \
            "Ldconfig conf includes writable directory: ${file}" \
            "Same risk as above — writable paths in library search path." \
            "Remove these entries." \
            "T1574.006"
        fi
      done < <(find "${item}" -type f -print0 2>/dev/null)
    fi
  done
}

check_pam_modules() {
  sub_header "PAM Configuration"
  local pam_dirs=("/etc/pam.d" "/etc/pam.conf")
  local item
  for item in "${pam_dirs[@]}"; do
    [[ -e "${item}" ]] || continue
    if [[ -f "${item}" ]]; then
      local content
      content="$(cat "${item}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE '(pam_exec|pam_unix_so.*nullok|pam_permit)'; then
        local snippet
        snippet="$(echo "${content}" | grep -iE '(pam_exec|nullok|pam_permit)')" || true
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious PAM configuration: ${item}" \
          "${snippet}" \
          "PAM hooks can execute arbitrary code at auth time." \
          "Review PAM configuration and remove unauthorized modules." \
          "T1547.001"
      fi
    elif [[ -d "${item}" ]]; then
      local file
      while IFS= read -r -d '' file; do
        local content
        content="$(cat "${file}" 2>/dev/null)" || continue
        if echo "${content}" | grep -qiE 'pam_exec'; then
          local exec_line
          exec_line="$(echo "${content}" | grep -i 'pam_exec' | head -1)" || true
          add_finding "MEDIUM" "Medium" "Persistence" \
            "PAM exec module in ${file}" \
            "${exec_line}" \
            "Verify this PAM exec module is authorized and necessary." \
            "T1547.001"
        fi
      done < <(find "${item}" -type f -print0 2>/dev/null)
    fi
  done
}

check_networkmanager_dispatcher() {
  sub_header "NetworkManager Dispatcher"
  local nm_dirs=("/etc/NetworkManager/dispatcher.d" "/usr/lib/NetworkManager/dispatcher.d")
  local dir
  for dir in "${nm_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    local file
    while IFS= read -r -d '' file; do
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|reverse|shell)'; then
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious NetworkManager dispatcher script: ${file}" \
          "NetworkManager dispatchers run on interface events and can maintain access." \
          "Investigate and remove unauthorized scripts." \
          "T1543.002"
      fi
    done < <(find "${dir}" -type f -print0 2>/dev/null)
  done
}

check_udev_rules() {
  sub_header "Udev Rules"
  local udev_dirs=("/etc/udev/rules.d" "/lib/udev/rules.d" "/usr/lib/udev/rules.d" "/run/udev/rules.d")
  local dir
  for dir in "${udev_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    # Only inspect custom rules under /etc; skip /lib and /usr/lib to avoid noise
    [[ "${dir}" == /lib/* || "${dir}" == /usr/lib/* ]] && continue
    local file
    while IFS= read -r -d '' file; do
      [[ "${file}" != *.rules ]] && continue
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE '(RUN\+=|PROGRAM=).*(/tmp/|/dev/shm/|curl|wget|bash|nc |base64)'; then
        local snippet
        snippet="$(echo "${content}" | grep -iE '(RUN|PROGRAM)' | head -3)" || true
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious udev rule: ${file}" \
          "${snippet}" \
          "Udev rules can run scripts when devices appear and are a persistence vector." \
          "Remove unauthorized rules." \
          "T1543.002"
      fi
    done < <(find "${dir}" -type f -name '*.rules' -print0 2>/dev/null)
  done
}

check_modules_load() {
  sub_header "Kernel Module Auto-load"
  local ml_dirs=("/etc/modules-load.d" "/run/modules-load.d" "/usr/lib/modules-load.d")
  local dir
  for dir in "${ml_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    # Skip distro defaults under /usr/lib
    [[ "${dir}" == /usr/lib/* ]] && continue
    local file
    while IFS= read -r -d '' file; do
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      local mod
      while IFS= read -r mod; do
        [[ -z "${mod}" || "${mod}" =~ ^[[:space:]]*# ]] && continue
        # Check whitelist
        if is_whitelisted_module "${mod}"; then
          debug "Whitelisted module in auto-load: ${mod}"
          continue
        fi
        if ! modinfo "${mod}" &>/dev/null; then
          add_finding "MEDIUM" "Medium" "Persistence" \
            "Unknown kernel module in auto-load: ${mod} (${file})" \
            "Module metadata not found via modinfo." \
            "Unknown modules can be used to load rootkits." \
            "Verify this module is legitimate and remove it if unknown." \
            "T1547.006"
        fi
      done <<< "${content}"
    done < <(find "${dir}" -type f -print0 2>/dev/null)
  done
}

check_tmpfiles_d() {
  sub_header "Tmpfiles.d Configuration"
  local tf_dirs=("/etc/tmpfiles.d" "/usr/lib/tmpfiles.d")
  local dir
  for dir in "${tf_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    [[ "${dir}" == /usr/lib/* ]] && continue
    local file
    while IFS= read -r -d '' file; do
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE '(curl|wget|bash|nc |base64|/dev/tcp)'; then
        add_finding "HIGH" "High" "Persistence" \
          "Suspicious tmpfiles.d entry: ${file}" \
          "Tmpfiles.d can create files at boot and be abused for persistence." \
          "Investigate and remove unauthorized entries." \
          "T1543.002"
      fi
    done < <(find "${dir}" -type f -print0 2>/dev/null)
  done
}

check_sysctl_d() {
  sub_header "Sysctl.d Configuration"
  local sc_dirs=("/etc/sysctl.d" "/run/sysctl.d" "/usr/lib/sysctl.d")
  local dir
  for dir in "${sc_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    [[ "${dir}" == /usr/lib/* ]] && continue
    local file
    while IFS= read -r -d '' file; do
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE '(kernel.core_pattern.*\||net.ipv4.ip_forward.*1|kernel.kexec_load.*1)'; then
        local snippet
        snippet="$(echo "${content}" | grep -iE '(core_pattern|ip_forward|kexec)')" || true
        add_finding "MEDIUM" "Medium" "Persistence" \
          "Notable sysctl configuration: ${file}" \
          "${snippet}" \
          "Some sysctl changes can be used for persistence or privilege escalation." \
          "Verify these settings are intentional." \
          "T1543.002"
      fi
    done < <(find "${dir}" -type f -name '*.conf' -print0 2>/dev/null)
  done
}

check_initramfs_hooks() {
  sub_header "Initramfs Hooks"
  local hook_dirs=()
  [[ -d /etc/initramfs-tools/hooks.d ]] && hook_dirs+=("/etc/initramfs-tools/hooks.d")
  [[ -d /etc/mkinitcpio.d ]] && hook_dirs+=("/etc/mkinitcpio.d")
  [[ -d /etc/dracut.conf.d ]] && hook_dirs+=("/etc/dracut.conf.d")
  local dir
  for dir in "${hook_dirs[@]}"; do
    [[ -d "${dir}" ]] || continue
    local file
    while IFS= read -r -d '' file; do
      local content
      content="$(cat "${file}" 2>/dev/null)" || continue
      if echo "${content}" | grep -qiE "${_persistence_patterns}"; then
        add_finding "CRITICAL" "High" "Persistence" \
          "Suspicious initramfs hook: ${file}" \
          "Hooks run during early boot and can embed persistence." \
          "Investigate immediately." \
          "T1543.002"
      fi
    done < <(find "${dir}" -type f -print0 2>/dev/null)
  done
}

export -f scan_persistence
