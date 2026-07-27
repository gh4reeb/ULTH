#!/usr/bin/env bash
# ==============================================================================
# ULTH Filesystem Module
# ==============================================================================
# Checks for hidden files/dirs in /tmp, world-writable executables, SUID/SGID,
# capabilities, executables in temp dirs, recently modified binaries,
# unexpected ELF files in writable areas, and scripts in tmp.
# ==============================================================================

scan_filesystem() {
  section_header "Filesystem Analysis"
  find_hidden_files_in_tmp
  find_hidden_dirs_in_tmp
  find_world_writable_executables
  find_suid_files
  find_sgid_files
  find_capabilities
  find_tmp_executables
  find_recently_modified_binaries
  find_unexpected_elf_in_writable
  find_scripts_in_tmp
}

# -----------------------------------------------------------------------------
# Sub-checks
# -----------------------------------------------------------------------------

find_hidden_files_in_tmp() {
  sub_header "Hidden Files in Sensitive Locations"
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    add_finding "MEDIUM" "Medium" "Filesystem" \
      "Hidden file in temporary directory: ${file}" \
      "Hidden files in /tmp, /var/tmp, /dev/shm are often used by attackers to hide payloads." \
      "Verify this file is legitimate." \
      "T1564.001"
  done < <(find /tmp /var/tmp /dev/shm -name '.*' -type f 2>/dev/null | head -30)
}

find_hidden_dirs_in_tmp() {
  sub_header "Hidden Directories in Sensitive Locations"
  local dir
  while IFS= read -r dir; do
    [[ -z "${dir}" ]] && continue
    add_finding "MEDIUM" "Medium" "Filesystem" \
      "Hidden directory in temporary directory: ${dir}" \
      "Hidden directories may contain dropped tools or data." \
      "Verify this directory is legitimate." \
      "T1564.001"
  done < <(find /tmp /var/tmp /dev/shm -name '.*' -type d 2>/dev/null | head -20)
}

find_world_writable_executables() {
  sub_header "World-Writable Executables"
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    add_finding "HIGH" "High" "Filesystem" \
      "World-writable executable: ${file}" \
      "World-writable binaries can be overwritten by attackers to escalate privileges." \
      "Remove world-write permission from executables." \
      "T1574.010"
  done < <(find / -xdev -type f -perm -002 -executable 2>/dev/null | head -50)
}

find_suid_files() {
  sub_header "SUID Files"
  local suid_files
  suid_files="$(find / -xdev -type f -perm -4000 2>/dev/null | sort)" || true
  {
    echo "  SUID files:"
    echo "${suid_files}"
  } >> "${ULTH_CACHE_MODULES}"
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    case "$(basename "${file}")"
        in bash|sh|zsh|ksh|csh|tcsh|dash|python*|perl*|ruby*|php*|nc|ncat|nmap|vim*|less|more|find|xargs|env|cp|mv|ln|chmod|chown|chgrp|mkdir|rm|touch|cat|tee|dd|tar|gzip|bzip2|zip|unzip|awk|sed|gawk|ed|pico|nano)
      add_finding "CRITICAL" "High" "Filesystem" \
        "Unusual SUID binary: ${file}" \
        "These binaries should not normally be SUID." \
        "SUID shells or editors are powerful privesc vectors." \
        "Investigate immediately. Remove SUID if not required." \
        "T1548.001"
      ;;
    esac
  done <<< "${suid_files}"
}

find_sgid_files() {
  sub_header "SGID Files"
  local sgid_files
  sgid_files="$(find / -xdev -type f -perm -2000 2>/dev/null | sort)" || true
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    case "$(basename "${file}")" in
      bash|sh|python*|perl*|ruby*|php*|nc|vim*|less|more)
        add_finding "HIGH" "High" "Filesystem" \
          "Unusual SGID binary: ${file}" \
          "SGID on these binaries is unusual and risky." \
          "Investigate this SGID binary." \
          "T1548.001"
        ;;
    esac
  done <<< "${sgid_files}"
}

find_capabilities() {
  sub_header "File Capabilities"
  if ! cmd_exists getcap; then
    debug "getcap not available — skipping capabilities check"
    return 0
  fi
  local cap_files
  cap_files="$(getcap -r / 2>/dev/null | head -100)" || true
  {
    echo "  Capabilities:"
    echo "${cap_files}"
  } >> "${ULTH_CACHE_MODULES}"
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    if echo "${line}" | grep -qiE '(cap_setuid|cap_setgid|cap_dac_override|cap_dac_read_search|cap_net_raw|cap_net_admin|cap_sys_admin|cap_sys_ptrace|cap_sys_boot)'; then
      local fname
      fname="$(echo "${line}" | awk '{print $1}')"
      case "$(basename "${fname}")" in
        ping|ping6|arping|capsh|getcap|setcap|docker*|containerd*|runc|ceph*)
          debug "Known capability usage: ${fname}"
          ;;
        *)
          add_finding "MEDIUM" "Medium" "Filesystem" \
            "Notable file capability: ${line}" \
            "Privileged capabilities can bypass normal access controls." \
            "Verify this capability is authorized." \
            "T1548.001"
          ;;
      esac
    fi
  done <<< "${cap_files}"
}

find_tmp_executables() {
  sub_header "Executables in Temporary Directories"
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    add_finding "HIGH" "High" "Filesystem" \
      "Executable in temporary directory: ${file}" \
      "Executables in tmp dirs are a strong indicator of malicious activity." \
      "Investigate and remove unauthorized executables." \
      "T1105"
  done < <(find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null | head -30)
}

find_recently_modified_binaries() {
  sub_header "Recently Modified Binaries"
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    local pkg_info=""
    if [[ -n "${PKG_MANAGER:-}" ]]; then
      case "${PKG_MANAGER}" in
        apt) pkg_info="$(dpkg -S "${file}" 2>/dev/null | head -1)" || true ;;
        dnf|yum) pkg_info="$(rpm -qf "${file}" 2>/dev/null)" || true ;;
        pacman) pkg_info="$(pacman -Qo "${file}" 2>/dev/null)" || true ;;
      esac
    fi
    add_finding "LOW" "Low" "Filesystem" \
      "Recently modified binary: ${file}" \
      "Package: ${pkg_info}" \
      "Recently modified system binaries may indicate tampering or unauthorized updates." \
      "Verify this binary was intentionally updated." \
      "T1574.001"
  done < <(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin \
    -type f -executable -mtime -7 2>/dev/null | head -50)
}

find_unexpected_elf_in_writable() {
  sub_header "Unexpected ELF Files in User Writable Areas"
  # ELF shared libraries in writable locations
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    if file "${file}" 2>/dev/null | grep -q 'ELF'; then
      add_finding "HIGH" "High" "Filesystem" \
        "ELF shared library in writable location: ${file}" \
        "Malicious shared libraries can hijack application execution." \
        "Investigate immediately." \
        "T1574.006"
    fi
  done < <(find /tmp /var/tmp /dev/shm /home -type f -name '*.so' -o -name '*.so.*' 2>/dev/null | head -30)
  # Any ELF files in temp directories (except common log/pid files)
  local elf_hidden
  elf_hidden="$(find /tmp /var/tmp /dev/shm -type f ! -name '*.txt' ! -name '*.log' ! -name '*.pid' \
    -exec file {} \; 2>/dev/null | grep 'ELF' | head -20)" || true
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    add_finding "HIGH" "High" "Filesystem" \
      "ELF file in temporary directory" \
      "${line}" \
      "ELF files in tmp are suspicious and may be payloads." \
      "Investigate this ELF file." \
      "T1105"
  done <<< "${elf_hidden}"
}

find_scripts_in_tmp() {
  sub_header "Scripts in Writable Directories"
  local file
  while IFS= read -r file; do
    [[ -z "${file}" ]] && continue
    add_finding "HIGH" "High" "Filesystem" \
      "Script in temporary directory: ${file}" \
      "Scripts in tmp are often used as download-and-execute payloads." \
      "Investigate this script file." \
      "T1059.004"
  done < <(find /tmp /var/tmp /dev/shm -type f \( -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.rb' \) 2>/dev/null | head -20)
}

export -f scan_filesystem
