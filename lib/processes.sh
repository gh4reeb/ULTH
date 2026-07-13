#!/usr/bin/env bash
# ==============================================================================
# ULTH Processes Module
# ==============================================================================
# Detects suspicious processes, deleted executables, fileless execution, and
# reverse shell indicators.
# ==============================================================================

scan_processes() {
  section_header "Process Analysis"
  check_deleted_executables
  check_reverse_shells
  check_service_shells
  check_tmp_executables
  check_memfd_execution
  check_hidden_processes
  check_high_cpu
  check_high_memory
  check_orphan_processes
}

# -----------------------------------------------------------------------------
# Sub-checks
# -----------------------------------------------------------------------------

check_deleted_executables() {
  sub_header "Deleted Executables"
  if ! cmd_exists lsof; then
    debug "lsof not available — skipping deleted executable check"
    return 0
  fi
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    add_finding "HIGH" "High" "Processes" \
      "Process with deleted executable" \
      "${line}" \
      "Running a deleted binary often indicates fileless malware or a packed binary that removed itself from disk." \
      "Capture the binary from memory if possible, investigate the parent process, and review recent file changes." \
      "T1059.004"
  done < <(lsof +L1 2>/dev/null | grep -E 'DEL|deleted' | grep -v '\.so\.' | head -50)
}

check_reverse_shells() {
  sub_header "Reverse Shell Indicators"
  if ! cmd_exists ps; then
    debug "ps not available — skipping reverse shell check"
    return 0
  fi
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    # Exclude the grep process itself
    [[ "${line}" =~ grep ]] && continue
    add_finding "CRITICAL" "Critical" "Processes" \
      "Possible reverse shell detected" \
      "${line}" \
      "Command line matches common reverse shell patterns." \
      "Kill the process, capture its binary and memory, block the remote IP, and review persistence mechanisms." \
      "T1059.004,T1071.001"
  done < <(ps -eo args 2>/dev/null | grep -iE '(bash -i|sh -i|nc -[el]|ncat -[el]|/dev/tcp/|mkfifo|socat TCP|python -c.*socket|perl -e.*socket|ruby -r.*socket|php -r.*socket|powershell.*TCPClient|Invoke-ReverseShell)')
}

check_service_shells() {
  sub_header "Service Spawned Shells"
  if ! cmd_exists ps; then
    debug "ps not available — skipping service shell check"
    return 0
  fi
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    add_finding "HIGH" "Medium" "Processes" \
      "Shell spawned by service process" \
      "${line}" \
      "Web server or database service spawning an interactive shell is suspicious and may indicate RCE exploitation." \
      "Verify this shell session is authorized (e.g., admin debug shell). If not, treat as compromised and investigate the service." \
      "T1059.004"
  done < <(ps -eo pid,ppid,comm,args 2>/dev/null | awk '$3 ~ /^(sshd|nginx|apache|httpd|www-data|mysql|postgres|redis)$/ && $4 ~ /(bash|sh|zsh|csh|ksh)$/')
}

check_tmp_executables() {
  sub_header "Executables from Temporary Directories"
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    add_finding "HIGH" "High" "Processes" \
      "Process executing from temporary directory" \
      "${line}" \
      "Attackers commonly drop and run payloads from /tmp, /var/tmp, or /dev/shm." \
      "Investigate the binary, quarantine it, and block the parent process. Check for download/curl/wget in command line." \
      "T1059.004,T1105"
  done < <(ps -eo pid,ppid,comm,args 2>/dev/null | grep -E '(/tmp/|/dev/shm/|/var/tmp/)' | grep -v grep | head -30)
}

check_memfd_execution() {
  sub_header "Memfd/Anonymous Memory Execution"
  local line
  if cmd_exists lsof; then
    while IFS= read -r line; do
      [[ -z "${line}" ]] && continue
      if echo "${line}" | grep -qiE '\.sh|\.py|\.so|bash|python|perl|ruby'; then
        add_finding "CRITICAL" "High" "Processes" \
          "Possible memfd/fileless execution detected" \
          "${line}" \
          "Fileless execution from memory is a strong indicator of advanced malware." \
          "Capture memory, freeze the process, identify the payload source, and scan for rootkits." \
          "T1059.004,T1036.001"
      fi
    done < <(lsof 2>/dev/null | grep -i 'memfd\|deleted' | head -20)
  fi

  # Check for anonymous executable memory via /proc/PID/maps
  local pid_dir
  for pid_dir in /proc/[0-9]*/; do
    [[ -d "${pid_dir}" ]] || continue
    local pid
    pid="$(basename "${pid_dir}")"
    # Skip self
    [[ "${pid}" -eq $$ ]] && continue
    if [[ -f "${pid_dir}/maps" ]]; then
      local anon_exec
      anon_exec="$(grep 'r.xp' "${pid_dir}/maps" 2>/dev/null | grep -vE '(\.so|\.txt|\.ko|heap|stack|\[vdso\]|\[vvar\])' | head -3)" || true
      if [[ -n "${anon_exec}" ]]; then
        local cmdline
        cmdline="$(tr '\0' ' ' < "${pid_dir}/cmdline" 2>/dev/null)" || cmdline="(unreadable)"
        add_finding "HIGH" "Medium" "Processes" \
          "Anonymous executable memory in PID ${pid}" \
          "Cmdline: ${cmdline}\nMaps: ${anon_exec}" \
          "Anonymous executable memory can indicate packed or injected code." \
          "Investigate the process and consider capturing its memory for analysis." \
          "T1059.004,T1036.001"
      fi
    fi
  done
}

check_hidden_processes() {
  sub_header "Hidden Processes (ps vs /proc)"
  if ! cmd_exists ps; then
    debug "ps not available — skipping hidden process check"
    return 0
  fi
  local ps_pids proc_pids hidden
  ps_pids="$(ps -eo pid --no-headers 2>/dev/null | sort -n)" || true
  proc_pids="$(ls -d /proc/[0-9]* 2>/dev/null | sed 's|/proc/||' | sort -n)" || true
  hidden="$(comm -23 <(echo "${proc_pids}") <(echo "${ps_pids}") 2>/dev/null)" || true
  local pid
  for pid in ${hidden}; do
    [[ -z "${pid}" ]] && continue
    if [[ -f "/proc/${pid}/cmdline" ]]; then
      local cmdline
      cmdline="$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null)" || cmdline="(none)"
      add_finding "HIGH" "High" "Processes" \
        "Possible hidden process: PID ${pid}" \
        "Cmdline: ${cmdline}" \
        "Process exists in /proc but not in ps output — possible rootkit behavior." \
        "Capture memory, check for kernel modules, and consider rebooting into a trusted environment." \
        "T1014,T1562.001"
    fi
  done
}

check_high_cpu() {
  sub_header "High CPU Processes"
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    add_finding "LOW" "Low" "Processes" \
      "High CPU process detected" \
      "${line}" \
      "Sustained high CPU may indicate cryptomining or a runaway process." \
      "Verify this is expected. If not, profile the process and check command-line arguments." \
      "T1496"
  done < <(ps -eo pid,ppid,%cpu,comm,args --sort=-%cpu 2>/dev/null | awk 'NR>1 && $3 > 80.0')
}

check_high_memory() {
  sub_header "High Memory Processes"
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    add_finding "LOW" "Low" "Processes" \
      "High memory process detected" \
      "${line}" \
      "High memory usage can indicate memory leaks or credential dumping." \
      "Verify this is expected behavior for the service." \
      "T1005"
  done < <(ps -eo pid,ppid,%mem,comm,args --sort=-%mem 2>/dev/null | awk 'NR>1 && $3 > 50.0')
}

check_orphan_processes() {
  sub_header "Orphan Processes"
  local orphans
  orphans="$(ps -eo pid,ppid,comm 2>/dev/null | awk '$2 == 1 && $3 !~ /^(systemd|init|kthreadd|bash|sh|sshd)$/')" || true
  local ocount
  ocount="$(echo "${orphans}" | grep -c . 2>/dev/null)" || ocount=0
  debug "Orphan processes: ${ocount}"
}

export -f scan_processes
