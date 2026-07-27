#!/usr/bin/env bash
# ==============================================================================
# IoC_linux.sh - Universal Linux IOC Scanner
# ==============================================================================
# Description: Multi-distribution Linux incident response and security auditing tool
# Version: 1.0.0
# Author: Made with love by Adil Shafiq
# License: MIT
# ==============================================================================
set -Eeuo pipefail

# ==============================================================================
# TRAP AND ERROR HANDLING
# ==============================================================================
readonly SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}")"
readonly SCRIPT_PID="$$"
readonly SCRIPT_START_EPOCH="$(date +%s)"

# Temporary directory for all working files
readonly SCAN_TMPDIR="$(mktemp -d -t "ioc_scan_XXXXXX" 2>/dev/null || echo "/tmp/ioc_scan_${SCRIPT_PID}")"
mkdir -p "${SCAN_TMPDIR}" 2>/dev/null || { echo "FATAL: Cannot create temp dir"; exit 1; }

# Output files
readonly REPORT_DIR="${SCAN_TMPDIR}/reports"
mkdir -p "${REPORT_DIR}"
readonly JSON_REPORT="${REPORT_DIR}/scan_report.json"
readonly HTML_REPORT="${REPORT_DIR}/scan_report.html"
readonly TEXT_REPORT="${REPORT_DIR}/scan_report.txt"
readonly LOG_FILE="${REPORT_DIR}/scan.log"

# Finding databases
readonly FINDINGS_DB="${SCAN_TMPDIR}/findings.db"
readonly ENVIRONMENT_DB="${SCAN_TMPDIR}/environment.db"
readonly PROCESSES_DB="${SCAN_TMPDIR}/processes.db"
readonly NETWORK_DB="${SCAN_TMPDIR}/network.db"
readonly FILESYSTEM_DB="${SCAN_TMPDIR}/filesystem.db"
readonly KERNEL_DB="${SCAN_TMPDIR}/kernel.db"
readonly PACKAGES_DB="${SCAN_TMPDIR}/packages.db"
readonly USERS_DB="${SCAN_TMPDIR}/users.db"
readonly PERSISTENCE_DB="${SCAN_TMPDIR}/persistence.db"
readonly TOOLS_DB="${SCAN_TMPDIR}/tools.db"

# Initialize databases
for db in "${FINDINGS_DB}" "${ENVIRONMENT_DB}" "${PROCESSES_DB}" "${NETWORK_DB}" \
          "${FILESYSTEM_DB}" "${KERNEL_DB}" "${PACKAGES_DB}" "${USERS_DB}" \
          "${PERSISTENCE_DB}" "${TOOLS_DB}"; do
    : > "${db}"
done

# Global state
INTERNET_AVAILABLE="false"
OFFLINE_MODE="false"
VERBOSE_MODE="false"
QUIET_MODE="false"
NO_COLOR="false"
SKIP_TOOLS="false"
SKIP_NETWORK="false"
INSTALL_TOOLS="false"
FINDING_COUNT=0
CRITICAL_COUNT=0
HIGH_COUNT=0
MEDIUM_COUNT=0
LOW_COUNT=0
INFO_COUNT=0
SECTION_NUMBER=0

# ==============================================================================
# COLOR DEFINITIONS
# ==============================================================================
init_colors() {
    if [[ "${NO_COLOR}" == "true" ]] || [[ ! -t 1 ]]; then
        C_RESET="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_MAGENTA="" C_CYAN="" C_BOLD="" C_DIM=""
        return 0
    fi
    C_RESET='\033[0m'
    C_RED='\033[0;31m'
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[0;33m'
    C_BLUE='\033[0;34m'
    C_MAGENTA='\033[0;35m'
    C_CYAN='\033[0;36m'
    C_BOLD='\033[1m'
    C_DIM='\033[2m'
}

# ==============================================================================
# LOGGING FUNCTIONS
# ==============================================================================
log() {
    local level="$1"
    shift
    local msg="$*"
    local timestamp
    timestamp="$(date '+%Y-%m-%d %H:%M:%S')"
    local log_line="[${timestamp}] [${level}] ${msg}"
    echo "${log_line}" >> "${LOG_FILE}" 2>/dev/null || true
}

log_info() { log "INFO" "$@"; }
log_warn() { log "WARN" "$@"; }
log_error() { log "ERROR" "$@"; }
log_debug() { log "DEBUG" "$@"; }

# ==============================================================================
# OUTPUT FUNCTIONS
# ==============================================================================
print_msg() {
    local color="$1"
    shift
    local msg="$*"
    if [[ "${QUIET_MODE}" != "true" ]]; then
        echo -e "${color}${msg}${C_RESET}"
    fi
}

info() { print_msg "${C_CYAN}" "[INFO] $*"; log_info "$*"; }
warn() { print_msg "${C_YELLOW}" "[WARN] $*"; log_warn "$*"; }
error() { print_msg "${C_RED}" "[ERROR] $*"; log_error "$*"; }
success() { print_msg "${C_GREEN}" "[OK] $*"; log_info "$*"; }
debug() { if [[ "${VERBOSE_MODE}" == "true" ]]; then print_msg "${C_DIM}" "[DEBUG] $*"; fi; log_debug "$*"; }

section_header() {
    ((SECTION_NUMBER++)) || true
    local title="$*"
    if [[ "${QUIET_MODE}" != "true" ]]; then
        echo ""
        echo -e "${C_BOLD}${C_BLUE}════════════════════════════════════════════════════════════════════${C_RESET}"
        echo -e "${C_BOLD}${C_BLUE}  ${SECTION_NUMBER}. ${title}${C_RESET}"
        echo -e "${C_BOLD}${C_BLUE}════════════════════════════════════════════════════════════════════${C_RESET}"
    fi
    log_info "=== SECTION ${SECTION_NUMBER}: ${title} ==="
}

sub_header() {
    local title="$*"
    if [[ "${QUIET_MODE}" != "true" ]]; then
        echo -e "${C_BOLD}${C_CYAN}  ── ${title} ──${C_RESET}"
    fi
}

# ==============================================================================
# FINDING MANAGEMENT
# ==============================================================================
add_finding() {
    local severity="$1"
    local confidence="$2"
    local category="$3"
    local description="$4"
    local detail="${5:-}"
    local recommendation="${6:-Investigate and verify if this is authorized.}"

    ((FINDING_COUNT++)) || true

    case "${severity}" in
        CRITICAL) ((CRITICAL_COUNT++)) || true ;;
        HIGH)     ((HIGH_COUNT++)) || true ;;
        MEDIUM)   ((MEDIUM_COUNT++)) || true ;;
        LOW)      ((LOW_COUNT++)) || true ;;
        INFO)     ((INFO_COUNT++)) || true ;;
    esac

    local timestamp
    timestamp="$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')"

    local severity_color="${C_DIM}"
    case "${severity}" in
        CRITICAL) severity_color="${C_RED}${C_BOLD}" ;;
        HIGH)     severity_color="${C_RED}" ;;
        MEDIUM)   severity_color="${C_YELLOW}" ;;
        LOW)      severity_color="${C_GREEN}" ;;
        INFO)     severity_color="${C_CYAN}" ;;
    esac

    if [[ "${QUIET_MODE}" != "true" ]]; then
        echo -e "  ${severity_color}[${severity}]${C_RESET} (${confidence}) ${category}: ${description}"
        if [[ -n "${detail}" && "${VERBOSE_MODE}" == "true" ]]; then
            echo -e "    ${C_DIM}${detail}${C_RESET}"
        fi
    fi

    # Escape fields for JSON
    local json_desc json_detail json_rec
    json_desc="$(echo "${description}" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g' 2>/dev/null || echo "${description}")"
    json_detail="$(echo "${detail}" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g' 2>/dev/null || echo "${detail}")"
    json_rec="$(echo "${recommendation}" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g' 2>/dev/null || echo "${recommendation}")"

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "${timestamp}" "${severity}" "${confidence}" "${category}" \
        "${json_desc}" "${json_detail}" "${json_rec}" "${SCRIPT_PID}" >> "${FINDINGS_DB}"

    log_info "FINDING: [${severity}] [${confidence}] ${category}: ${description}"
}

# ==============================================================================
# ERROR TRAP
# ==============================================================================
trap_err() {
    local exit_code=$?
    local line_no="$1"
    local func="$2"
    local cmd="$3"
    log_error "Error in ${func} at line ${line_no} (exit code ${exit_code}): ${cmd}"
}

trap_exit() {
    local exit_code=$?
    if [[ ${exit_code} -ne 0 ]] && [[ ${exit_code} -ne 127 ]]; then
        log_error "Script exiting with code ${exit_code}"
    fi
}

trap 'trap_err "$LINENO" "${FUNCNAME[0]:-main}" "${BASH_COMMAND}"' ERR
trap 'trap_exit $?' EXIT

# ==============================================================================
# SAFE COMMAND WRAPPER
# ==============================================================================
safe_cmd() {
    local cmd="$1"
    shift
    if command -v "${cmd}" &>/dev/null; then
        "${cmd}" "$@" 2>/dev/null || return $?
    else
        return 127
    fi
}

cmd_exists() {
    command -v "$1" &>/dev/null
}

# ==============================================================================
# ENVIRONMENT DETECTION
# ==============================================================================
DISTRO_ID=""
DISTRO_VERSION=""
DISTRO_CODENAME=""
DISTRO_PRETTY=""
KERNEL_VERSION=""
KERNEL_ARCH=""
VIRTUALIZATION=""
CONTAINER_TYPE=""
HOSTNAME_VAL=""
UPTIME_VAL=""
TIMEZONE_VAL=""
PKG_MANAGER=""

detect_distro() {
    sub_header "Distribution Detection"

    if [[ -f /etc/os-release ]]; then
        while IFS='=' read -r key value; do
            value="$(echo "${value}" | tr -d '"')"
            case "${key}" in
                ID)          DISTRO_ID="${value,,}" ;;
                VERSION_ID)  DISTRO_VERSION="${value}" ;;
                VERSION_CODENAME) DISTRO_CODENAME="${value}" ;;
                PRETTY_NAME) DISTRO_PRETTY="${value}" ;;
            esac
        done < /etc/os-release
    fi

    if [[ -z "${DISTRO_ID}" ]]; then
        if [[ -f /etc/debian_version ]]; then
            DISTRO_ID="debian"
            DISTRO_VERSION="$(cat /etc/debian_version)"
        elif [[ -f /etc/redhat-release ]]; then
            DISTRO_ID="$(cat /etc/redhat-release | head -1)"
            DISTRO_VERSION=""
        elif [[ -f /etc/arch-release ]]; then
            DISTRO_ID="arch"
        elif [[ -f /etc/alpine-release ]]; then
            DISTRO_ID="alpine"
            DISTRO_VERSION="$(cat /etc/alpine-release)"
        elif [[ -f /etc/gentoo-release ]]; then
            DISTRO_ID="gentoo"
        elif [[ -f /etc/SuSE-release ]]; then
            DISTRO_ID="opensuse"
        fi
    fi

    if [[ -z "${DISTRO_PRETTY}" ]]; then
        DISTRO_PRETTY="${DISTRO_ID} ${DISTRO_VERSION}"
    fi

    echo "  ID: ${DISTRO_ID}" >> "${ENVIRONMENT_DB}"
    echo "  Version: ${DISTRO_VERSION}" >> "${ENVIRONMENT_DB}"
    echo "  Codename: ${DISTRO_CODENAME}" >> "${ENVIRONMENT_DB}"
    echo "  Pretty: ${DISTRO_PRETTY}" >> "${ENVIRONMENT_DB}"

    info "Distribution: ${DISTRO_PRETTY}"
    debug "ID=${DISTRO_ID} VERSION=${DISTRO_VERSION} CODENAME=${DISTRO_CODENAME}"
}

detect_kernel() {
    sub_header "Kernel Detection"
    KERNEL_VERSION="$(uname -r 2>/dev/null || echo "unknown")"
    KERNEL_ARCH="$(uname -m 2>/dev/null || echo "unknown")"

    echo "  Kernel: ${KERNEL_VERSION}" >> "${ENVIRONMENT_DB}"
    echo "  Architecture: ${KERNEL_ARCH}" >> "${ENVIRONMENT_DB}"

    info "Kernel: ${KERNEL_VERSION}"
    info "Architecture: ${KERNEL_ARCH}"
}

detect_virtualization() {
    sub_header "Virtualization Detection"
    VIRTUALIZATION="bare-metal"

    if cmd_exists systemd-detect-virt; then
        VIRTUALIZATION="$(systemd-detect-virt 2>/dev/null || echo "bare-metal")"
    fi

    if [[ "${VIRTUALIZATION}" == "bare-metal" ]] || [[ -z "${VIRTUALIZATION}" ]]; then
        if [[ -f /sys/hypervisor/uuid ]] && [[ "$(cat /sys/hypervisor/uuid 2>/dev/null)" != "00000000-0000-0000-0000-000000000000" ]]; then
            VIRTUALIZATION="xen"
        elif grep -qi 'vmware\|virtualbox\|vbox\|kvm\|qemu' /sys/class/dmi/id/product_name 2>/dev/null; then
            local pname
            pname="$(cat /sys/class/dmi/id/product_name 2>/dev/null)"
            case "${pname,,}" in
                *vmware*)  VIRTUALIZATION="vmware" ;;
                *virtual*|*vbox*) VIRTUALIZATION="virtualbox" ;;
                *kvm*)     VIRTUALIZATION="kvm" ;;
                *qemu*)    VIRTUALIZATION="qemu" ;;
            esac
        elif grep -q 'Vendor: QEMU' /proc/cpuinfo 2>/dev/null; then
            VIRTUALIZATION="qemu"
        elif [[ -f /.dockerenv ]]; then
            VIRTUALIZATION="docker"
        fi
    fi

    echo "  Virtualization: ${VIRTUALIZATION}" >> "${ENVIRONMENT_DB}"
    info "Virtualization: ${VIRTUALIZATION}"
}

detect_container() {
    sub_header "Container Detection"
    CONTAINER_TYPE="none"

    if [[ -f /.dockerenv ]]; then
        CONTAINER_TYPE="docker"
    elif [[ -f /run/nvidia/driver/etc/.dockerenv ]]; then
        CONTAINER_TYPE="docker-nvidia"
    elif grep -qE '(docker|lxc|containerd|podman)' /proc/1/cgroup 2>/dev/null; then
        if grep -q 'docker' /proc/1/cgroup 2>/dev/null; then
            CONTAINER_TYPE="docker"
        elif grep -q 'lxc' /proc/1/cgroup 2>/dev/null; then
            CONTAINER_TYPE="lxc"
        elif grep -q 'containerd' /proc/1/cgroup 2>/dev/null; then
            CONTAINER_TYPE="containerd"
        elif grep -q 'podman' /proc/1/cgroup 2>/dev/null; then
            CONTAINER_TYPE="podman"
        fi
    fi

    if [[ "${CONTAINER_TYPE}" == "none" ]] && cmd_exists systemd-detect-virt; then
        local cvirt
        cvirt="$(systemd-detect-virt --container 2>/dev/null || echo "none")"
        if [[ "${cvirt}" != "none" ]]; then
            CONTAINER_TYPE="${cvirt}"
        fi
    fi

    echo "  Container: ${CONTAINER_TYPE}" >> "${ENVIRONMENT_DB}"
    info "Container: ${CONTAINER_TYPE}"
}

detect_host_info() {
    sub_header "Host Information"
    HOSTNAME_VAL="$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo "unknown")"
    UPTIME_VAL="$(uptime 2>/dev/null || echo "unknown")"
    TIMEZONE_VAL="$(readlink -f /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||' || timedatectl show -p Timezone --value 2>/dev/null || echo "unknown")"

    echo "  Hostname: ${HOSTNAME_VAL}" >> "${ENVIRONMENT_DB}"
    echo "  Uptime: ${UPTIME_VAL}" >> "${ENVIRONMENT_DB}"
    echo "  Timezone: ${TIMEZONE_VAL}" >> "${ENVIRONMENT_DB}"

    info "Hostname: ${HOSTNAME_VAL}"
    info "Uptime: ${UPTIME_VAL}"
    info "Timezone: ${TIMEZONE_VAL}"
}

detect_package_manager() {
    sub_header "Package Manager Detection"
    PKG_MANAGER="unknown"

    case "${DISTRO_ID}" in
        debian|ubuntu|kali|linuxmint|pop)
            if cmd_exists apt; then PKG_MANAGER="apt"; fi
            ;;
        rhel|centos|rocky|almalinux|ol|fedora)
            if cmd_exists dnf; then PKG_MANAGER="dnf"
            elif cmd_exists yum; then PKG_MANAGER="yum"; fi
            ;;
        arch|manjaro|endeavouros)
            if cmd_exists pacman; then PKG_MANAGER="pacman"; fi
            ;;
        alpine)
            if cmd_exists apk; then PKG_MANAGER="apk"; fi
            ;;
        opensuse*|sles)
            if cmd_exists zypper; then PKG_MANAGER="zypper"; fi
            ;;
        gentoo)
            if cmd_exists emerge; then PKG_MANAGER="emerge"; fi
            ;;
    esac

    if [[ "${PKG_MANAGER}" == "unknown" ]]; then
        for pm in apt dnf yum pacman apk zypper emerge; do
            if cmd_exists "${pm}"; then PKG_MANAGER="${pm}"; break; fi
        done
    fi

    echo "  Package Manager: ${PKG_MANAGER}" >> "${ENVIRONMENT_DB}"
    info "Package Manager: ${PKG_MANAGER}"
}

check_environment() {
    section_header "Environment Detection"
    detect_distro
    detect_kernel
    detect_virtualization
    detect_container
    detect_host_info
    detect_package_manager
}

# ==============================================================================
# INTERNET CONNECTIVITY
# ==============================================================================
check_internet() {
    section_header "Internet Connectivity Check"
    local has_net="false"

    if ping -c 1 -W 2 8.8.8.8 &>/dev/null; then
        has_net="true"
    fi

    if [[ "${has_net}" == "false" ]] && cmd_exists host; then
        if host -W 2 google.com &>/dev/null; then has_net="true"; fi
    fi

    if [[ "${has_net}" == "false" ]] && cmd_exists curl; then
        if curl -s --connect-timeout 3 http://detectportal.firefox.com/success.txt 2>/dev/null | grep -q "success"; then
            has_net="true"
        fi
    fi

    if [[ "${has_net}" == "false" ]] && cmd_exists wget; then
        if wget -q --spider --timeout=3 http://google.com 2>/dev/null; then has_net="true"; fi
    fi

    if [[ "${has_net}" == "false" ]]; then
        for iface in /sys/class/net/*/operstate; do
            if [[ -f "${iface}" ]] && grep -q "up" "${iface}" 2>/dev/null; then
                has_net="maybe"; break
            fi
        done
    fi

    if [[ "${has_net}" == "true" ]]; then
        INTERNET_AVAILABLE="true"
        OFFLINE_MODE="false"
        success "Internet connectivity detected"
    elif [[ "${has_net}" == "maybe" ]]; then
        INTERNET_AVAILABLE="false"
        OFFLINE_MODE="true"
        warn "Network interface up but connectivity not confirmed - operating in offline mode"
    else
        INTERNET_AVAILABLE="false"
        OFFLINE_MODE="true"
        warn "No internet connectivity - operating in offline mode"
    fi

    log_info "INTERNET=${INTERNET_AVAILABLE} OFFLINE=${OFFLINE_MODE}"
}

# ==============================================================================
# TOOL INSTALLATION
# ==============================================================================
install_tool_apt() {
    local tool="$1"
    debug "Attempting to install ${tool} via apt"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>/dev/null || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${tool}" 2>/dev/null || true
}

install_tool_dnf() {
    local tool="$1"
    debug "Attempting to install ${tool} via dnf"
    dnf install -y -q "${tool}" 2>/dev/null || true
}

install_tool_yum() {
    local tool="$1"
    debug "Attempting to install ${tool} via yum"
    yum install -y -q "${tool}" 2>/dev/null || true
}

install_tool_pacman() {
    local tool="$1"
    debug "Attempting to install ${tool} via pacman"
    pacman -Sy --noconfirm "${tool}" 2>/dev/null || true
}

install_tool_apk() {
    local tool="$1"
    debug "Attempting to install ${tool} via apk"
    apk add --quiet "${tool}" 2>/dev/null || true
}

install_tool_zypper() {
    local tool="$1"
    debug "Attempting to install ${tool} via zypper"
    zypper --non-interactive --quiet install "${tool}" 2>/dev/null || true
}

install_tool_emerge() {
    local tool="$1"
    debug "Attempting to install ${tool} via emerge"
    emerge --quiet-build --quiet-fail "${tool}" 2>/dev/null || true
}

install_tool() {
    local tool="$1"
    if cmd_exists "${tool}"; then return 0; fi
    if [[ "${OFFLINE_MODE}" == "true" ]]; then return 1; fi
    if [[ "${INSTALL_TOOLS}" != "true" ]]; then return 1; fi

    case "${PKG_MANAGER}" in
        apt)     install_tool_apt "${tool}" ;;
        dnf)     install_tool_dnf "${tool}" ;;
        yum)     install_tool_yum "${tool}" ;;
        pacman)  install_tool_pacman "${tool}" ;;
        apk)     install_tool_apk "${tool}" ;;
        zypper)  install_tool_zypper "${tool}" ;;
        emerge)  install_tool_emerge "${tool}" ;;
        *)       return 1 ;;
    esac

    cmd_exists "${tool}"
}

install_optional_tools() {
    section_header "Optional Security Tools Installation"

    if [[ "${SKIP_TOOLS}" == "true" ]]; then
        info "Tool installation skipped by user"; return 0
    fi
    if [[ "${OFFLINE_MODE}" == "true" ]]; then
        info "Offline mode - skipping tool installation"; return 0
    fi
    if [[ "${INSTALL_TOOLS}" != "true" ]]; then
        info "Tool installation not requested (use --install-tools to enable)"; return 0
    fi

    info "Attempting to install optional security tools..."
    local tools_to_try=()

    case "${PKG_MANAGER}" in
        apt)
            tools_to_try=("debsums" "rkhunter" "chkrootkit" "lynis" "clamav" "clamav-daemon" "yara" "osquery" "aide" "tripwire" "lsof" "iproute2" "iptables" "nftables" "p7zip-full" "unzip")
            ;;
        dnf|yum)
            tools_to_try=("rpmverify" "rkhunter" "chkrootkit" "lynis" "clamav" "clamav-update" "yara" "osquery" "aide" "tripwire" "lsof" "iproute" "iptables" "nftables" "p7zip" "unzip")
            ;;
        pacman)
            tools_to_try=("rkhunter" "chkrootkit" "lynis" "clamav" "yara" "osquery" "aide" "lsof" "iproute2" "iptables" "nftables" "p7zip" "unzip")
            ;;
        apk)
            tools_to_try=("rkhunter" "clamav" "yara" "lsof" "iptables" "nftables" "p7zip" "unzip")
            ;;
        zypper)
            tools_to_try=("rkhunter" "chkrootkit" "lynis" "clamav" "yara" "lsof" "iproute2" "iptables" "nftables" "p7zip" "unzip")
            ;;
        emerge)
            tools_to_try=("app-forensics/rkhunter" "app-antivirus/clamav" "app-admin/lynis" "app-admin/aide" "sys-process/lsof")
            ;;
    esac

    local installed=0
    for tool in "${tools_to_try[@]}"; do
        if install_tool "${tool}"; then
            success "Installed: ${tool}"
            ((installed++)) || true
        else
            debug "Could not install: ${tool}"
        fi
    done

    info "Installed ${installed} new tools"
}

# ==============================================================================
# PACKAGE INTEGRITY
# ==============================================================================
check_package_integrity_debian() {
    sub_header "Debian Package Integrity (debsums)"
    if ! cmd_exists debsums; then
        warn "debsums not installed - skipping Debian package verification"; return 0
    fi

    local output
    output="$(debsums -ac 2>/dev/null)" || true
    if [[ -n "${output}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            add_finding "MEDIUM" "High" "Package Integrity" \
                "Modified package file detected" "${line}" \
                "Verify if modification is authorized. Reinstall package if compromised."
        done <<< "${output}"
    else
        debug "No modified package files detected by debsums"
    fi
}

check_package_integrity_rpm() {
    sub_header "RPM Package Integrity"
    local output
    output="$(rpm -Va 2>/dev/null)" || true
    if [[ -n "${output}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            local changes="${line:0:8}"
            local filepath="${line:9}"
            local change_desc=""
            [[ "${changes:0:1}" == "S" ]] && change_desc+="size "
            [[ "${changes:1:1}" == "5" ]] && change_desc+="md5 "
            [[ "${changes:2:1}" == "T" ]] && change_desc+="mtime "
            [[ "${changes:3:1}" == "D" ]] && change_desc+="device "
            [[ "${changes:4:1}" == "U" ]] && change_desc+="user "
            [[ "${changes:5:1}" == "G" ]] && change_desc+="group "
            [[ "${changes:6:1}" == "M" ]] && change_desc+="mode "
            [[ "${changes:7:1}" == "F" ]] && change_desc+="capabilities "
            change_desc="$(echo "${change_desc}" | sed 's/ $//')"
            add_finding "MEDIUM" "High" "Package Integrity" \
                "Modified RPM file: ${change_desc}" "${filepath}" \
                "Verify if modification is authorized. Run 'rpm -qf ${filepath}' to identify package."
        done <<< "${output}"
    else
        debug "No modified RPM files detected"
    fi
}

check_package_integrity_pacman() {
    sub_header "Arch Package Integrity (pacman)"
    if ! cmd_exists pacman; then
        warn "pacman not available - skipping"; return 0
    fi

    local output
    output="$(pacman -Qkk 2>&1)" || true
    local modified_files
    modified_files="$(echo "${output}" | grep -E 'warning:.*(modified|unreferenced)' 2>/dev/null)" || true
    if [[ -n "${modified_files}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            add_finding "MEDIUM" "High" "Package Integrity" \
                "Modified Arch package file" "${line}" \
                "Verify if modification is authorized. Reinstall package if compromised."
        done <<< "${modified_files}"
    else
        debug "No modified Arch package files detected"
    fi
}

check_package_integrity_apk() {
    sub_header "Alpine Package Integrity (apk)"
    if ! cmd_exists apk; then
        warn "apk not available - skipping"; return 0
    fi

    local output
    output="$(apk verify 2>&1)" || true
    if [[ -n "${output}" ]]; then
        local failures
        failures="$(echo "${output}" | grep -iE '(fail|error|modify|changed|corrupt)' 2>/dev/null)" || true
        if [[ -n "${failures}" ]]; then
            while IFS= read -r line; do
                [[ -z "${line}" ]] && continue
                add_finding "MEDIUM" "High" "Package Integrity" \
                    "Alpine package verification issue" "${line}" \
                    "Verify if modification is authorized. Reinstall package if compromised."
            done <<< "${failures}"
        fi
    else
        debug "No Alpine package integrity issues detected"
    fi
}

check_package_integrity() {
    section_header "Package Integrity Verification"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${PACKAGES_DB}"

    case "${PKG_MANAGER}" in
        apt) check_package_integrity_debian ;;
        dnf|yum) check_package_integrity_rpm ;;
        pacman) check_package_integrity_pacman ;;
        apk) check_package_integrity_apk ;;
        zypper) check_package_integrity_rpm ;;
        emerge) warn "Gentoo/Portage does not provide built-in package integrity verification" ;;
        *) warn "Unknown package manager - skipping package integrity check" ;;
    esac
}

# ==============================================================================
# USER SECURITY
# ==============================================================================
check_uid_zero_accounts() {
    sub_header "UID 0 Accounts"
    local uid0_accounts
    uid0_accounts="$(awk -F: '$3 == 0 {print $1}' /etc/passwd 2>/dev/null)" || true
    local count=0
    while IFS= read -r account; do
        [[ -z "${account}" ]] && continue
        ((count++)) || true
        if [[ "${account}" != "root" ]]; then
            add_finding "CRITICAL" "Critical" "User Security" \
                "Non-root account with UID 0: ${account}" "" \
                "Immediately investigate. This is a critical backdoor indicator."
        else
            debug "Standard root account found"
        fi
    done <<< "${uid0_accounts}"
    echo "  UID 0 accounts: ${count}" >> "${USERS_DB}"
}

check_duplicate_uids() {
    sub_header "Duplicate UIDs"
    local dup_uids
    dup_uids="$(awk -F: '{print $3}' /etc/passwd 2>/dev/null | sort | uniq -d)" || true
    while IFS= read -r uid; do
        [[ -z "${uid}" ]] && continue
        local accounts
        accounts="$(awk -F: -v u="${uid}" '$3 == u {print $1}' /etc/passwd 2>/dev/null)" || true
        add_finding "HIGH" "High" "User Security" \
            "Duplicate UID ${uid} found for accounts: ${accounts}" "" \
            "Review accounts sharing UID ${uid} and ensure this is intentional."
    done <<< "${dup_uids}"
}

check_duplicate_gids() {
    sub_header "Duplicate GIDs"
    local dup_gids
    dup_gids="$(awk -F: '{print $4}' /etc/passwd 2>/dev/null | sort | uniq -d)" || true
    while IFS= read -r gid; do
        [[ -z "${gid}" ]] && continue
        local accounts
        accounts="$(awk -F: -v g="${gid}" '$4 == g {print $1}' /etc/passwd 2>/dev/null)" || true
        add_finding "MEDIUM" "Medium" "User Security" \
            "Duplicate GID ${gid} found for accounts: ${accounts}" "" \
            "Review accounts sharing GID ${gid} and ensure this is intentional."
    done <<< "${dup_gids}"
}

check_empty_passwords() {
    sub_header "Empty Passwords"
    if [[ ! -f /etc/shadow ]]; then
        warn "Cannot check /etc/shadow - permission denied or file missing"; return 0
    fi
    local empty_pass
    empty_pass="$(awk -F: '($2 == "" || $2 == "!") {print $1}' /etc/shadow 2>/dev/null)" || true
    while IFS= read -r account; do
        [[ -z "${account}" ]] && continue
        add_finding "CRITICAL" "Critical" "User Security" \
            "Account with empty or disabled password: ${account}" "" \
            "Set a password or lock the account immediately."
    done <<< "${empty_pass}"
}

check_locked_accounts() {
    sub_header "Locked Accounts"
    local locked
    locked="$(awk -F: '$2 ~ /^[!*]/ {print $1}' /etc/shadow 2>/dev/null)" || true
    local lock_count=0
    while IFS= read -r account; do
        [[ -z "${account}" ]] && continue
        ((lock_count++)) || true
    done <<< "${locked}"
    debug "Found ${lock_count} locked accounts"
    echo "  Locked accounts: ${lock_count}" >> "${USERS_DB}"
}

check_sudoers() {
    sub_header "Sudoers Configuration"
    local sudoers_dirs=("/etc/sudoers" "/etc/sudoers.d/")
    for item in "${sudoers_dirs[@]}"; do
        if [[ -e "${item}" ]]; then
            if grep -rE 'NOPASSWD|!authenticate' "${item}" 2>/dev/null; then
                add_finding "HIGH" "High" "User Security" \
                    "NOPASSWD sudo rule found" "$(grep -rE 'NOPASSWD|!authenticate' "${item}" 2>/dev/null)" \
                    "Review NOPASSWD rules and minimize where possible."
            fi
            if grep -rE 'ALL\s*=\s*\(ALL\)\s*ALL' "${item}" 2>/dev/null | grep -v '^#'; then
                add_finding "MEDIUM" "Medium" "User Security" \
                    "Broad sudo privilege found" "$(grep -rE 'ALL\s*=\s*\(ALL\)\s*ALL' "${item}" 2>/dev/null | grep -v '^#')" \
                    "Restrict sudo privileges to specific commands."
            fi
            if [[ -f "${item}" ]]; then
                local perms
                perms="$(stat -c '%a' "${item}" 2>/dev/null || stat -f '%Lp' "${item}" 2>/dev/null || echo "unknown")"
                if [[ "${perms}" != "0440" ]] && [[ "${perms}" != "unknown" ]]; then
                    add_finding "HIGH" "High" "User Security" \
                        "Sudoers file has non-standard permissions: ${perms}" "${item}" \
                        "Set sudoers file permissions to 0440."
                fi
            fi
        fi
    done

    if [[ -d /etc/sudoers.d ]]; then
        local dir_perms
        dir_perms="$(stat -c '%a' /etc/sudoers.d 2>/dev/null || stat -f '%Lp' /etc/sudoers.d 2>/dev/null || echo "unknown")"
        if [[ "${dir_perms}" != "0750" ]] && [[ "${dir_perms}" != "0755" ]] && [[ "${dir_perms}" != "unknown" ]]; then
            add_finding "MEDIUM" "Medium" "User Security" \
                "sudoers.d directory has non-standard permissions: ${dir_perms}" \
                "Set to 0750 or 0755."
        fi
    fi
}

check_sudo_wheel_groups() {
    sub_header "Sudo/Wheel Group Members"
    local members=""
    if getent group sudo &>/dev/null; then
        members="$(getent group sudo | cut -d: -f4)"
        if [[ -n "${members}" ]]; then
            echo "  Sudo group members: ${members}" >> "${USERS_DB}"
            debug "Sudo group members: ${members}"
        fi
    fi
    if getent group wheel &>/dev/null; then
        members="$(getent group wheel | cut -d: -f4)"
        if [[ -n "${members}" ]]; then
            echo "  Wheel group members: ${members}" >> "${USERS_DB}"
            debug "Wheel group members: ${members}"
        fi
    fi
}

check_recent_users() {
    sub_header "Recent User Activity"
    if cmd_exists last; then
        local recent
        recent="$(last -20 -w 2>/dev/null)" || true
        if [[ -n "${recent}" ]]; then
            echo "  Recent logins:" >> "${USERS_DB}"
            echo "${recent}" >> "${USERS_DB}"
            debug "Recent logins collected"
        fi
    fi
}

check_lastlog() {
    sub_header "Lastlog Analysis"
    if cmd_exists lastlog; then
        local never_logged
        never_logged="$(lastlog 2>/dev/null | grep 'Never logged in' | awk '{print $1}')" || true
        while IFS= read -r user; do
            [[ -z "${user}" ]] && continue
            local uid
            uid="$(id -u "${user}" 2>/dev/null)" || continue
            if [[ "${uid}" -ge 1000 ]]; then
                add_finding "LOW" "Low" "User Security" \
                    "User ${user} (UID ${uid}) has never logged in" "" \
                    "Verify this account is legitimate and needed."
            fi
        done <<< "${never_logged}"
    fi
}

check_failed_logins() {
    sub_header "Failed Login Attempts"
    if cmd_exists faillog; then
        local failures
        failures="$(faillog -a 2>/dev/null | grep -v '^$' | grep -v 'Username' | awk '$2 > 0 {print $0}')" || true
        if [[ -n "${failures}" ]]; then
            echo "  Failed logins:" >> "${USERS_DB}"
            echo "${failures}" >> "${USERS_DB}"
            while IFS= read -r line; do
                [[ -z "${line}" ]] && continue
                add_finding "MEDIUM" "Medium" "User Security" \
                    "Failed login attempts detected" "${line}" \
                    "Investigate potential brute force attack."
            done <<< "${failures}"
        fi
    fi

    if [[ -f /var/log/auth.log ]]; then
        local auth_failures
        auth_failures="$(grep -c 'Failed password' /var/log/auth.log 2>/dev/null)" || true
        if [[ -n "${auth_failures}" ]] && [[ "${auth_failures}" -gt 10 ]]; then
            add_finding "MEDIUM" "Medium" "User Security" \
                "High number of failed SSH logins: ${auth_failures}" "" \
                "Consider implementing fail2ban or adjusting firewall rules."
        fi
    fi

    if cmd_exists journalctl; then
        local jnl_failures
        jnl_failures="$(journalctl -u sshd --since "24 hours ago" -q 2>/dev/null | grep -c 'Failed password' 2>/dev/null)" || true
        if [[ -n "${jnl_failures}" ]] && [[ "${jnl_failures}" -gt 10 ]]; then
            add_finding "MEDIUM" "Medium" "User Security" \
                "High number of failed SSH logins (journal): ${jnl_failures}" "" \
                "Consider implementing fail2ban or adjusting firewall rules."
        fi
    fi
}

check_authorized_keys() {
    sub_header "SSH Authorized Keys"
    local key_dirs=()
    while IFS=: read -r user _ uid _ _ home _; do
        if [[ "${uid}" -ge 1000 ]] && [[ -d "${home}/.ssh" ]]; then
            key_dirs+=("${home}/.ssh")
        fi
    done < /etc/passwd

    if [[ -d /root/.ssh ]]; then
        key_dirs+=("/root/.ssh")
    fi

    for dir in "${key_dirs[@]}"; do
        for keyfile in "${dir}"/authorized_keys "${dir}"/authorized_keys2; do
            if [[ -f "${keyfile}" ]]; then
                local key_count
                key_count="$(grep -cE 'ssh-(rsa|ed25519|ecdsa|dss)' "${keyfile}" 2>/dev/null)" || key_count=0
                if [[ "${key_count}" -gt 0 ]]; then
                    debug "Found ${key_count} keys in ${keyfile}"
                    while IFS= read -r key_line; do
                        [[ -z "${key_line}" ]] && continue
                        local comment
                        comment="$(echo "${key_line}" | awk '{print $NF}')"
                        case "${comment}" in
                            ""|"imported-openssh-key"|"root@"*"") debug "Key comment: ${comment} in ${keyfile}" ;;
                        esac
                    done < "${keyfile}"

                    local key_perms
                    key_perms="$(stat -c '%a' "${keyfile}" 2>/dev/null || stat -f '%Lp' "${keyfile}" 2>/dev/null || echo "unknown")"
                    if [[ "${key_perms}" != "0600" ]] && [[ "${key_perms}" != "0644" ]] && [[ "${key_perms}" != "unknown" ]]; then
                        add_finding "MEDIUM" "Medium" "User Security" \
                            "SSH authorized_keys has non-standard permissions: ${key_perms}" "${keyfile}" \
                            "Set permissions to 0600."
                    fi
                fi
            fi
        done
    done

    if [[ -d /etc/ssh ]]; then
        local ca_keys
        ca_keys="$(find /etc/ssh -name '*.pub' -type f 2>/dev/null)" || true
        while IFS= read -r ca; do
            [[ -z "${ca}" ]] && continue
            if grep -q 'cert-authority' "${ca}" 2>/dev/null; then
                debug "SSH CA key found: ${ca}"
                echo "  SSH CA: ${ca}" >> "${USERS_DB}"
            fi
        done <<< "${ca_keys}"
    fi
}

check_user_security() {
    section_header "User Security"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${USERS_DB}"
    check_uid_zero_accounts
    check_duplicate_uids
    check_duplicate_gids
    check_empty_passwords
    check_locked_accounts
    check_sudoers
    check_sudo_wheel_groups
    check_recent_users
    check_lastlog
    check_failed_logins
    check_authorized_keys
}

# ==============================================================================
# PERSISTENCE CHECKS
# ==============================================================================
check_cron_persistence() {
    sub_header "Cron Jobs"
    local cron_dirs=("/etc/cron.d" "/etc/cron.daily" "/etc/cron.hourly" "/etc/cron.weekly" "/etc/cron.monthly" "/var/spool/cron/crontabs")

    for dir in "${cron_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                [[ -z "${file}" ]] && continue
                case "$(basename "${file}")" in
                    .placeholder|0anacron|sysstat|logrotate|mdadm|raid-check|cups) continue ;;
                esac

                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                [[ -z "${content}" ]] && continue

                if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|eval |mkfifo|socket|python -c|perl -e|ruby -e|powershell)'; then
                    add_finding "CRITICAL" "High" "Persistence" \
                        "Suspicious cron job detected" "File: ${file}\nContent: $(echo "${content}" | head -5)" \
                        "Immediately investigate and remove unauthorized cron jobs."
                fi

                if [[ -w "${file}" ]]; then
                    add_finding "HIGH" "High" "Persistence" \
                        "World/group writable cron file: ${file}" "" \
                        "Restrict permissions on cron files."
                fi
            done < <(find "${dir}" -type f -print0 2>/dev/null)
        fi
    done

    while IFS=: read -r user _ uid _ _ home _; do
        if [[ "${uid}" -ge 1000 ]] && [[ -f "${home}/.crontab" ]]; then
            local crontab_content
            crontab_content="$(cat "${home}/.crontab" 2>/dev/null)" || true
            if echo "${crontab_content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d)'; then
                add_finding "CRITICAL" "High" "Persistence" \
                    "Suspicious user crontab: ${user}" "${crontab_content}" \
                    "Investigate user crontab."
            fi
        fi
    done < /etc/passwd
}

check_anacron_persistence() {
    sub_header "Anacron Jobs"
    if [[ -d /etc/anacrontab ]] || [[ -f /etc/anacrontab ]]; then
        local anacron_files
        anacron_files="$(find /etc -name 'anacrontab' -o -name '*.anacron' 2>/dev/null)" || true
        while IFS= read -r file; do
            [[ -z "${file}" ]] && continue
            if grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d)' "${file}" 2>/dev/null; then
                add_finding "HIGH" "High" "Persistence" \
                    "Suspicious anacron entry" "File: ${file}" \
                    "Investigate anacron configuration."
            fi
        done <<< "${anacron_files}"
    fi
}

check_systemd_services() {
    sub_header "Systemd Services"
    if ! cmd_exists systemctl; then
        debug "systemctl not available"; return 0
    fi

    local services
    services="$(systemctl list-unit-files --type=service --all --no-legend 2>/dev/null | awk '{print $1}')" || true
    while IFS= read -r svc; do
        [[ -z "${svc}" ]] && continue

        local svc_file
        svc_file="$(systemctl show "${svc}" -p FragmentPath --value 2>/dev/null)" || continue
        [[ -z "${svc_file}" ]] || [[ ! -f "${svc_file}" ]] && continue

        local content
        content="$(cat "${svc_file}" 2>/dev/null)" || continue

        if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo|Reverse|shell|/tmp/|/dev/shm/)'; then
            add_finding "CRITICAL" "High" "Persistence" \
                "Suspicious systemd service: ${svc}" "File: ${svc_file}\n$(echo "${content}" | grep -iE '(ExecStart|ExecReload)')" \
                "Immediately investigate this service."
        fi

        if [[ "${svc_file}" == /etc/systemd/* ]]; then
            if echo "${content}" | grep -qE 'ExecStart=' 2>/dev/null; then
                local exec_cmd
                exec_cmd="$(echo "${content}" | grep '^ExecStart=' | head -1 | sed 's/ExecStart=//' | awk '{print $1}')"
                if [[ -n "${exec_cmd}" ]] && [[ ! -x "${exec_cmd}" ]]; then
                    add_finding "MEDIUM" "Medium" "Persistence" \
                        "Systemd service references missing executable: ${svc}" "ExecStart: ${exec_cmd}" \
                        "Verify service configuration."
                fi
            fi
        fi
    done <<< "${services}"
}

check_systemd_timers() {
    sub_header "Systemd Timers"
    if ! cmd_exists systemctl; then return 0; fi

    local timers
    timers="$(systemctl list-timers --all --no-legend 2>/dev/null | awk '{print $NF}')" || true
    while IFS= read -r timer; do
        [[ -z "${timer}" ]] && continue

        local timer_file
        timer_file="$(systemctl show "${timer}" -p FragmentPath --value 2>/dev/null)" || continue
        [[ -z "${timer_file}" ]] || [[ ! -f "${timer_file}" ]] && continue

        local content
        content="$(cat "${timer_file}" 2>/dev/null)" || continue

        if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|/tmp/|/dev/shm/)'; then
            add_finding "HIGH" "High" "Persistence" \
                "Suspicious systemd timer: ${timer}" "File: ${timer_file}" \
                "Investigate timer configuration."
        fi
    done <<< "${timers}"
}

check_systemd_generators() {
    sub_header "Systemd Generators"
    local gen_dirs=("/etc/systemd/system-generators" "/run/systemd/system-generators" "/usr/local/lib/systemd/system-generators")
    for dir in "${gen_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                add_finding "HIGH" "High" "Persistence" \
                    "Custom systemd generator found: ${file}" "" \
                    "Verify this generator is authorized."
            done < <(find "${dir}" -type f -print0 2>/dev/null)
        fi
    done
}

check_systemd_user_services() {
    sub_header "Systemd User Services"
    local user_svc_dirs=()
    while IFS=: read -r user _ uid _ _ home _; do
        if [[ "${uid}" -ge 1000 ]]; then
            user_svc_dirs+=("${home}/.config/systemd/user")
        fi
    done < /etc/passwd

    for dir in "${user_svc_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d)'; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious user systemd service: ${file}" "" \
                        "Investigate user service."
                fi
            done < <(find "${dir}" -name '*.service' -type f -print0 2>/dev/null)
        fi
    done
}

check_rc_local() {
    sub_header "RC Local"
    local rc_files=("/etc/rc.local" "/etc/rc.d/rc.local")
    for file in "${rc_files[@]}"; do
        if [[ -f "${file}" ]]; then
            local content
            content="$(cat "${file}" 2>/dev/null)" || continue
            if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo|/tmp/|/dev/shm/)'; then
                add_finding "CRITICAL" "High" "Persistence" \
                    "Suspicious content in ${file}" "$(echo "${content}" | grep -iE '(curl|wget|bash|nc|base64)')" \
                    "Investigate rc.local content."
            fi
        fi
    done
}

check_init_scripts() {
    sub_header "Init Scripts"
    local init_dirs=("/etc/init.d" "/etc/rc.d" "/etc/rc.d/init.d")
    for dir in "${init_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo)'; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious init script: ${file}" "$(echo "${content}" | grep -iE '(curl|wget|bash|nc|base64)' | head -3)" \
                        "Investigate init script."
                fi
            done < <(find "${dir}" -type f -print0 2>/dev/null)
        fi
    done
}

check_profile_scripts() {
    sub_header "Profile Scripts"
    local profile_files=("/etc/profile" "/etc/profile.d/*.sh" "/etc/bash.bashrc" "/etc/zsh/zshrc" "/etc/zshrc")
    for pattern in "${profile_files[@]}"; do
        for file in ${pattern}; do
            [[ -f "${file}" ]] || continue
            local content
            content="$(cat "${file}" 2>/dev/null)" || continue
            if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo|eval |export.*PATH.*tmp)'; then
                add_finding "HIGH" "High" "Persistence" \
                    "Suspicious content in profile script: ${file}" "$(echo "${content}" | grep -iE '(curl|wget|bash|nc|base64|eval)' | head -3)" \
                    "Investigate profile script."
            fi
        done
    done
}

check_user_shell_rc() {
    sub_header "User Shell RC Files"
    while IFS=: read -r user _ uid _ _ home _; do
        [[ "${uid}" -lt 1000 ]] && continue
        [[ ! -d "${home}" ]] && continue

        for rcfile in ".bashrc" ".zshrc" ".bash_profile" ".profile" ".kshrc" ".cshrc" ".tcshrc"; do
            local file="${home}/${rcfile}"
            if [[ -f "${file}" ]]; then
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|mkfifo|eval |alias.*ssh|HISTFILE=/dev)'; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious content in user RC: ${file} (user: ${user})" \
                        "$(echo "${content}" | grep -iE '(curl|wget|bash|nc|base64|eval|alias|HISTFILE)' | head -3)" \
                        "Investigate user shell configuration."
                fi
            fi
        done
    done < /etc/passwd
}

check_ld_so_preload() {
    sub_header "LD.SO.PRELOAD"
    local preload_file="/etc/ld.so.preload"
    if [[ -f "${preload_file}" ]]; then
        local content
        content="$(cat "${preload_file}" 2>/dev/null)" || return 0
        if [[ -n "${content}" ]]; then
            while IFS= read -r line; do
                [[ -z "${line}" ]] || [[ "${line}" =~ ^# ]] && continue
                add_finding "CRITICAL" "Critical" "Persistence" \
                    "LD_PRELOAD library in ${preload_file}: ${line}" "" \
                    "This is a common rootkit technique. Investigate immediately."
            done <<< "${content}"
        fi
    fi
}

check_ldconfig() {
    sub_header "Ldconfig Configuration"
    local ld_dirs=("/etc/ld.so.conf" "/etc/ld.so.conf.d")
    for item in "${ld_dirs[@]}"; do
        if [[ -f "${item}" ]]; then
            local content
            content="$(cat "${item}" 2>/dev/null)" || continue
            if echo "${content}" | grep -qE '/tmp/|/dev/shm/|/var/tmp/' 2>/dev/null; then
                add_finding "CRITICAL" "High" "Persistence" \
                    "Ldconfig includes writable directory: ${item}" "" \
                    "Remove writable directories from ldconfig configuration."
            fi
        elif [[ -d "${item}" ]]; then
            while IFS= read -r -d '' file; do
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qE '/tmp/|/dev/shm/|/var/tmp/' 2>/dev/null; then
                    add_finding "CRITICAL" "High" "Persistence" \
                        "Ldconfig conf includes writable directory: ${file}" "" \
                        "Remove writable directories from ldconfig configuration."
                fi
            done < <(find "${item}" -type f -print0 2>/dev/null)
        fi
    done
}

check_pam_modules() {
    sub_header "PAM Configuration"
    local pam_dirs=("/etc/pam.d" "/etc/pam.conf")
    for item in "${pam_dirs[@]}"; do
        if [[ -f "${item}" ]]; then
            local content
            content="$(cat "${item}" 2>/dev/null)" || continue
            if echo "${content}" | grep -qiE '(pam_exec|pam_unix_so.*nullok|pam_permit)'; then
                add_finding "HIGH" "High" "Persistence" \
                    "Suspicious PAM configuration: ${item}" "$(echo "${content}" | grep -iE '(pam_exec|nullok|pam_permit)')" \
                    "Review PAM configuration for unauthorized modules."
            fi
        elif [[ -d "${item}" ]]; then
            while IFS= read -r -d '' file; do
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE 'pam_exec'; then
                    local exec_line
                    exec_line="$(echo "${content}" | grep -i 'pam_exec' | head -1)"
                    add_finding "MEDIUM" "Medium" "Persistence" \
                        "PAM exec module in ${file}" "${exec_line}" \
                        "Verify this PAM exec module is authorized."
                fi
            done < <(find "${item}" -type f -print0 2>/dev/null)
        fi
    done
}

check_networkmanager_dispatcher() {
    sub_header "NetworkManager Dispatcher"
    local nm_dirs=("/etc/NetworkManager/dispatcher.d" "/usr/lib/NetworkManager/dispatcher.d")
    for dir in "${nm_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|reverse|shell)'; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious NetworkManager dispatcher script: ${file}" "" \
                        "Investigate NetworkManager dispatcher script."
                fi
            done < <(find "${dir}" -type f -print0 2>/dev/null)
        fi
    done
}

check_udev_rules() {
    sub_header "Udev Rules"
    local udev_dirs=("/etc/udev/rules.d" "/lib/udev/rules.d" "/usr/lib/udev/rules.d" "/run/udev/rules.d")
    for dir in "${udev_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                [[ "${file}" == /lib/* ]] && continue
                [[ "${file}" == /usr/lib/* ]] && continue

                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(RUN\+=|PROGRAM=).*(/tmp/|/dev/shm/|curl|wget|bash|nc |base64)'; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious udev rule: ${file}" "$(echo "${content}" | grep -iE '(RUN|PROGRAM)' | head -3)" \
                        "Investigate udev rule."
                fi
            done < <(find "${dir}" -type f -name '*.rules' -print0 2>/dev/null)
        fi
    done
}

check_modules_load() {
    sub_header "Kernel Module Auto-load"
    local ml_dirs=("/etc/modules-load.d" "/run/modules-load.d" "/usr/lib/modules-load.d")
    for dir in "${ml_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                [[ "${file}" == /usr/lib/* ]] && continue
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                while IFS= read -r mod; do
                    [[ -z "${mod}" ]] || [[ "${mod}" =~ ^# ]] && continue
                    if ! modinfo "${mod}" &>/dev/null; then
                        add_finding "MEDIUM" "Medium" "Persistence" \
                            "Unknown kernel module in auto-load: ${mod} (${file})" "" \
                            "Verify this module is legitimate."
                    fi
                done <<< "${content}"
            done < <(find "${dir}" -type f -print0 2>/dev/null)
        fi
    done
}

check_tmpfiles_d() {
    sub_header "Tmpfiles.d Configuration"
    local tf_dirs=("/etc/tmpfiles.d" "/usr/lib/tmpfiles.d")
    for dir in "${tf_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                [[ "${file}" == /usr/lib/* ]] && continue
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(curl|wget|bash|nc |base64|/dev/tcp)'; then
                    add_finding "HIGH" "High" "Persistence" \
                        "Suspicious tmpfiles.d entry: ${file}" "" \
                        "Investigate tmpfiles.d configuration."
                fi
            done < <(find "${dir}" -type f -print0 2>/dev/null)
        fi
    done
}

check_sysctl_d() {
    sub_header "Sysctl.d Configuration"
    local sc_dirs=("/etc/sysctl.d" "/run/sysctl.d" "/usr/lib/sysctl.d")
    for dir in "${sc_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                [[ "${file}" == /usr/lib/* ]] && continue
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(kernel.core_pattern.*\||net.ipv4.ip_forward.*1|kernel.kexec_load.*1)'; then
                    add_finding "MEDIUM" "Medium" "Persistence" \
                        "Notable sysctl configuration: ${file}" "$(echo "${content}" | grep -iE '(core_pattern|ip_forward|kexec)')" \
                        "Verify sysctl settings are intentional."
                fi
            done < <(find "${dir}" -type f -name '*.conf' -print0 2>/dev/null)
        fi
    done
}

check_initramfs_hooks() {
    sub_header "Initramfs Hooks"
    local hook_dirs=()
    if [[ -d /etc/initramfs-tools/hooks.d ]]; then hook_dirs+=("/etc/initramfs-tools/hooks.d"); fi
    if [[ -d /etc/mkinitcpio.d ]]; then hook_dirs+=("/etc/mkinitcpio.d"); fi
    if [[ -d /etc/dracut.conf.d ]]; then hook_dirs+=("/etc/dracut.conf.d"); fi

    for dir in "${hook_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' file; do
                local content
                content="$(cat "${file}" 2>/dev/null)" || continue
                if echo "${content}" | grep -qiE '(curl|wget|bash -i|nc -|/dev/tcp|base64 -d|reverse|shell)'; then
                    add_finding "CRITICAL" "High" "Persistence" \
                        "Suspicious initramfs hook: ${file}" "" \
                        "Investigate initramfs hook immediately."
                fi
            done < <(find "${dir}" -type f -print0 2>/dev/null)
        fi
    done
}

check_persistence() {
    section_header "Persistence Mechanisms"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${PERSISTENCE_DB}"
    check_cron_persistence
    check_anacron_persistence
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

# ==============================================================================
# PROCESS ANALYSIS
# ==============================================================================
check_deleted_executables() {
    sub_header "Deleted Executables"
    if ! cmd_exists lsof; then
        warn "lsof not available - skipping deleted executable check"; return 0
    fi

    local deleted
    deleted="$(lsof +L1 2>/dev/null | grep -E 'DEL|deleted' | grep -vE '\.so\.' | head -50)" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "HIGH" "High" "Processes" \
            "Process running with deleted executable" "${line}" \
            "This could indicate a rootkit or fileless malware."
    done <<< "${deleted}"
}

check_suspicious_process_chains() {
    sub_header "Process Parent-Child Chains"
    if ! cmd_exists ps; then return 0; fi

    local service_shells
    service_shells="$(ps -eo pid,ppid,comm,args 2>/dev/null | awk '$3 ~ /^(sshd|nginx|apache|httpd|www-data|mysql|postgres|redis)$/ && $4 ~ /(bash|sh|zsh|csh|ksh)$/' 2>/dev/null)" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "HIGH" "Medium" "Processes" \
            "Shell spawned by service process" "${line}" \
            "Verify this shell session is authorized."
    done <<< "${service_shells}"
}

check_high_cpu_processes() {
    sub_header "High CPU Processes"
    local high_cpu
    high_cpu="$(ps -eo pid,ppid,%cpu,comm,args --sort=-%cpu 2>/dev/null | head -11 | tail -10 | awk '$3 > 80.0')" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "LOW" "Low" "Processes" \
            "High CPU process detected" "${line}" \
            "Verify this is expected behavior."
    done <<< "${high_cpu}"
}

check_high_memory_processes() {
    sub_header "High Memory Processes"
    local high_mem
    high_mem="$(ps -eo pid,ppid,%mem,comm,args --sort=-%mem 2>/dev/null | head -11 | tail -10 | awk '$3 > 50.0')" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "LOW" "Low" "Processes" \
            "High memory process detected" "${line}" \
            "Verify this is expected behavior."
    done <<< "${high_mem}"
}

check_zombie_processes() {
    sub_header "Zombie Processes"
    local zombies
    zombies="$(ps -eo pid,ppid,stat,comm 2>/dev/null | awk '$3 ~ /Z/')" || true
    local zcount
    zcount="$(echo "${zombies}" | grep -c . 2>/dev/null)" || zcount=0
    if [[ "${zcount}" -gt 5 ]]; then
        add_finding "LOW" "Low" "Processes" \
            "Multiple zombie processes detected: ${zcount}" "${zombies}" \
            "Investigate parent processes not reaping children."
    fi
    echo "  Zombie processes: ${zcount}" >> "${PROCESSES_DB}"
}

check_orphan_processes() {
    sub_header "Orphan Processes"
    local orphans
    orphans="$(ps -eo pid,ppid,comm 2>/dev/null | awk '$2 == 1 && $3 !~ /^(systemd|init|kthreadd|bash|sh|sshd)$/')" || true
    local ocount
    ocount="$(echo "${orphans}" | grep -c . 2>/dev/null)" || ocount=0
    debug "Orphan processes: ${ocount}"
    echo "  Orphan processes: ${ocount}" >> "${PROCESSES_DB}"
}

check_tmp_executables() {
    sub_header "Executables from Temp Directories"
    local tmp_procs
    tmp_procs="$(ps -eo pid,ppid,comm,args 2>/dev/null | grep -E '(/tmp/|/dev/shm/|/var/tmp/)' | grep -v grep | head -30)" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "HIGH" "High" "Processes" \
            "Process executing from temporary directory" "${line}" \
            "This is highly suspicious and should be investigated immediately."
    done <<< "${tmp_procs}"
}

check_memfd_execution() {
    sub_header "Memfd/Anonymous Memory Execution"
    if ! cmd_exists lsof; then return 0; fi

    local memfd_procs
    memfd_procs="$(lsof 2>/dev/null | grep -i 'memfd\|deleted' | grep -E '\.sh|\.py|\.so|bash|python|perl|ruby' | head -20)" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "CRITICAL" "High" "Processes" \
            "Possible memfd/fileless execution detected" "${line}" \
            "This is a strong indicator of fileless malware."
    done <<< "${memfd_procs}"

    if [[ -d /proc ]]; then
        for pid_dir in /proc/[0-9]*/; do
            [[ -d "${pid_dir}" ]] || continue
            local pid
            pid="$(basename "${pid_dir}")"
            [[ "${pid}" -eq $$ ]] && continue
            if [[ -f "${pid_dir}/maps" ]]; then
                local anon_exec
                anon_exec="$(grep 'r.xp' "${pid_dir}/maps" 2>/dev/null | grep -vE '(\.so|\.txt|\.ko|heap|stack|\[vdso\]|\[vvar\])' | head -3)" || true
                if [[ -n "${anon_exec}" ]]; then
                    local cmdline
                    cmdline="$(tr '\0' ' ' < "${pid_dir}/cmdline" 2>/dev/null)" || cmdline="unknown"
                    add_finding "HIGH" "Medium" "Processes" \
                        "Anonymous executable memory in PID ${pid}" "Cmdline: ${cmdline}\n${anon_exec}" \
                        "Possible fileless malware execution."
                fi
            fi
        done
    fi
}

check_processes() {
    section_header "Process Analysis"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${PROCESSES_DB}"
    check_deleted_executables
    check_suspicious_process_chains
    check_high_cpu_processes
    check_high_memory_processes
    check_zombie_processes
    check_orphan_processes
    check_tmp_executables
    check_memfd_execution
}

# ==============================================================================
# NETWORK ANALYSIS
# ==============================================================================
collect_ss_output() {
    sub_header "Socket Statistics (ss)"
    if cmd_exists ss; then
        local ss_out
        ss_out="$(ss -tulpn 2>/dev/null)" || true
        echo "  ss -tulpn:" >> "${NETWORK_DB}"
        echo "${ss_out}" >> "${NETWORK_DB}"
    fi
}

collect_netstat_output() {
    sub_header "Netstat Output"
    if cmd_exists netstat; then
        local ns_out
        ns_out="$(netstat -tulpn 2>/dev/null)" || true
        echo "  netstat -tulpn:" >> "${NETWORK_DB}"
        echo "${ns_out}" >> "${NETWORK_DB}"
    fi
}

collect_lsof_network() {
    sub_header "Network Connections (lsof)"
    if cmd_exists lsof; then
        local lf_out
        lf_out="$(lsof -i -n -P 2>/dev/null | head -100)" || true
        echo "  lsof -i:" >> "${NETWORK_DB}"
        echo "${lf_out}" >> "${NETWORK_DB}"
    fi
}

collect_iptables() {
    sub_header "IPTables Rules"
    if cmd_exists iptables; then
        local ipt_out
        ipt_out="$(iptables -L -n -v 2>/dev/null)" || true
        echo "  iptables -L -n -v:" >> "${NETWORK_DB}"
        echo "${ipt_out}" >> "${NETWORK_DB}"

        if echo "${ipt_out}" | grep -qiE '(ACCEPT.*0\.0\.0\.0/0|REDIRECT|DNAT|SNAT|MASQUERADE)'; then
            local suspicious
            suspicious="$(echo "${ipt_out}" | grep -iE '(REDIRECT|DNAT|SNAT|MASQUERADE)')" || true
            if [[ -n "${suspicious}" ]]; then
                add_finding "MEDIUM" "Medium" "Network" \
                    "Notable iptables NAT/redirect rules found" "${suspicious}" \
                    "Verify these NAT rules are authorized."
            fi
        fi
    fi
}

collect_nftables() {
    sub_header "NFTables Rules"
    if cmd_exists nft; then
        local nft_out
        nft_out="$(nft list ruleset 2>/dev/null)" || true
        echo "  nft list ruleset:" >> "${NETWORK_DB}"
        echo "${nft_out}" >> "${NETWORK_DB}"
    fi
}

collect_ip_rules() {
    sub_header "IP Rules"
    if cmd_exists ip; then
        local ipr_out
        ipr_out="$(ip rule list 2>/dev/null)" || true
        echo "  ip rule list:" >> "${NETWORK_DB}"
        echo "${ipr_out}" >> "${NETWORK_DB}"

        if echo "${ipr_out}" | grep -qiE '(tunnel|redirect|nat|fwmark)'; then
            add_finding "MEDIUM" "Medium" "Network" \
                "Notable IP routing rules found" "${ipr_out}" \
                "Verify these routing rules are authorized."
        fi
    fi
}

collect_ip_routes() {
    sub_header "IP Routes"
    if cmd_exists ip; then
        local iproute_out
        iproute_out="$(ip route show 2>/dev/null)" || true
        echo "  ip route show:" >> "${NETWORK_DB}"
        echo "${iproute_out}" >> "${NETWORK_DB}"

        if echo "${iproute_out}" | grep -qiE '(tun|tap|wg|vxlan|gre)'; then
            add_finding "LOW" "Low" "Network" \
                "Tunnel/VXLAN routes detected" "${iproute_out}" \
                "Verify tunnel interfaces are authorized."
        fi
    fi
}

collect_dns() {
    sub_header "DNS Configuration"
    local dns_files=("/etc/resolv.conf" "/etc/hosts")
    for file in "${dns_files[@]}"; do
        if [[ -f "${file}" ]]; then
            echo "  ${file}:" >> "${NETWORK_DB}"
            cat "${file}" >> "${NETWORK_DB}" 2>/dev/null || true
        fi
    done

    if [[ -f /etc/resolv.conf ]]; then
        local nameservers
        nameservers="$(grep '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}')" || true
        while IFS= read -r ns; do
            [[ -z "${ns}" ]] && continue
            case "${ns}" in
                8.8.8.8|8.8.4.4|1.1.1.1|1.0.0.1|9.9.9.9) debug "Known public DNS: ${ns}" ;;
                127.0.0.1|::1) debug "Local DNS: ${ns}" ;;
                *)
                    if [[ "${ns}" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.) ]]; then
                        debug "Private DNS server: ${ns}"
                    else
                        add_finding "LOW" "Low" "Network" \
                            "Unusual DNS server configured: ${ns}" "" \
                            "Verify this DNS server is authorized."
                    fi
                    ;;
            esac
        done <<< "${nameservers}"
    fi
}

collect_arp() {
    sub_header "ARP Table"
    if cmd_exists ip; then
        local arp_out
        arp_out="$(ip neigh show 2>/dev/null)" || true
        echo "  ARP table:" >> "${NETWORK_DB}"
        echo "${arp_out}" >> "${NETWORK_DB}"
    elif cmd_exists arp; then
        local arp_out
        arp_out="$(arp -a 2>/dev/null)" || true
        echo "  ARP table:" >> "${NETWORK_DB}"
        echo "${arp_out}" >> "${NETWORK_DB}"
    fi
}

check_unexpected_listeners() {
    sub_header "Unexpected Listening Ports"
    if ! cmd_exists ss; then return 0; fi

    local listeners
    listeners="$(ss -tlnp 2>/dev/null | awk 'NR>1 {print $4, $6}')" || true

    local suspicious_ports=(4444 5555 6666 6667 7777 8888 9999 31337 12345 23456 55555 1337)
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        for port in "${suspicious_ports[@]}"; do
            if echo "${line}" | grep -q ":${port} "; then
                add_finding "HIGH" "High" "Network" \
                    "Suspicious port listening: ${port}" "${line}" \
                    "Verify this service is authorized."
                break
            fi
        done
    done <<< "${listeners}"
}

check_unexpected_outbound() {
    sub_header "Unexpected Outbound Connections"
    if ! cmd_exists ss; then return 0; fi

    local established
    established="$(ss -tnp state established 2>/dev/null | awk 'NR>1 {print $5, $6}')" || true

    local c2_ports=(4444 5555 6666 6667 7777 8888 9999 31337 12345 23456)
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        for port in "${c2_ports[@]}"; do
            if echo "${line}" | grep -q ":${port} "; then
                add_finding "CRITICAL" "High" "Network" \
                    "Possible C2 connection on port ${port}" "${line}" \
                    "Immediately investigate this outbound connection."
                break
            fi
        done
    done <<< "${established}"
}

check_network() {
    section_header "Network Analysis"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${NETWORK_DB}"

    if [[ "${SKIP_NETWORK}" == "true" ]]; then
        info "Network checks skipped by user"; return 0
    fi

    collect_ss_output
    collect_netstat_output
    collect_lsof_network
    collect_iptables
    collect_nftables
    collect_ip_rules
    collect_ip_routes
    collect_dns
    collect_arp
    check_unexpected_listeners
    check_unexpected_outbound
}

# ==============================================================================
# FILESYSTEM ANALYSIS
# ==============================================================================
find_hidden_files() {
    sub_header "Hidden Files in Sensitive Locations"
    local hidden
    hidden="$(find /tmp /var/tmp /dev/shm -name '.*' -type f 2>/dev/null | head -30)" || true
    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        add_finding "MEDIUM" "Medium" "Filesystem" \
            "Hidden file in temporary directory: ${file}" "" \
            "Verify this file is legitimate."
    done <<< "${hidden}"
}

find_hidden_dirs() {
    sub_header "Hidden Directories in Sensitive Locations"
    local hidden_dirs
    hidden_dirs="$(find /tmp /var/tmp /dev/shm -name '.*' -type d 2>/dev/null | head -20)" || true
    while IFS= read -r dir; do
        [[ -z "${dir}" ]] && continue
        add_finding "MEDIUM" "Medium" "Filesystem" \
            "Hidden directory in temporary directory: ${dir}" "" \
            "Verify this directory is legitimate."
    done <<< "${hidden_dirs}"
}

find_world_writable() {
    sub_header "World-Writable Executables"
    local ww_files
    ww_files="$(find / -xdev -type f -perm -002 -executable 2>/dev/null | head -50)" || true
    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        add_finding "HIGH" "High" "Filesystem" \
            "World-writable executable: ${file}" "" \
            "Remove world-write permission from executables."
    done <<< "${ww_files}"
}

find_suid_files() {
    sub_header "SUID Files"
    local suid_files
    suid_files="$(find / -xdev -type f -perm -4000 2>/dev/null | sort)" || true
    echo "  SUID files:" >> "${FILESYSTEM_DB}"
    echo "${suid_files}" >> "${FILESYSTEM_DB}"

    local unusual_suid=()
    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        case "$(basename "${file}")" in
            bash|sh|zsh|ksh|csh|tcsh|dash|python*|perl*|ruby*|php*|nc|ncat|nmap|vim*|less|more|find|xargs|env|cp|mv|ln|chmod|chown|chgrp|mkdir|rm|touch|cat|tee|dd|tar|gzip|bzip2|zip|unzip|awk|sed|gawk|ed|pico|nano)
                unusual_suid+=("${file}")
                ;;
        esac
    done <<< "${suid_files}"

    for file in "${unusual_suid[@]}"; do
        add_finding "CRITICAL" "High" "Filesystem" \
            "Unusual SUID binary: ${file}" "" \
            "This binary should not normally be SUID. Investigate immediately."
    done
}

find_sgid_files() {
    sub_header "SGID Files"
    local sgid_files
    sgid_files="$(find / -xdev -type f -perm -2000 2>/dev/null | sort)" || true
    echo "  SGID files:" >> "${FILESYSTEM_DB}"
    echo "${sgid_files}" >> "${FILESYSTEM_DB}"

    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        case "$(basename "${file}")" in
            bash|sh|python*|perl*|ruby*|php*|nc|vim*|less|more)
                add_finding "HIGH" "High" "Filesystem" \
                    "Unusual SGID binary: ${file}" "" \
                    "Investigate this SGID binary."
                ;;
        esac
    done <<< "${sgid_files}"
}

find_capabilities() {
    sub_header "File Capabilities"
    if ! cmd_exists getcap; then
        debug "getcap not available - skipping capabilities check"; return 0
    fi

    local cap_files
    cap_files="$(getcap -r / 2>/dev/null | head -100)" || true
    echo "  Capabilities:" >> "${FILESYSTEM_DB}"
    echo "${cap_files}" >> "${FILESYSTEM_DB}"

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
                        "Notable file capability: ${line}" "" \
                        "Verify this capability is authorized."
                    ;;
            esac
        fi
    done <<< "${cap_files}"
}

find_tmp_executables() {
    sub_header "Executables in Temporary Directories"
    local tmp_execs
    tmp_execs="$(find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null | head -30)" || true
    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        add_finding "HIGH" "High" "Filesystem" \
            "Executable in temporary directory: ${file}" "" \
            "Investigate and remove unauthorized executables."
    done <<< "${tmp_execs}"
}

find_recently_modified_binaries() {
    sub_header "Recently Modified Binaries"
    local recent_bins
    recent_bins="$(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin \
        -type f -executable -mtime -7 2>/dev/null | head -50)" || true
    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        local pkg_info=""
        case "${PKG_MANAGER}" in
            apt) pkg_info="$(dpkg -S "${file}" 2>/dev/null | head -1)" || true ;;
            dnf|yum) pkg_info="$(rpm -qf "${file}" 2>/dev/null)" || true ;;
            pacman) pkg_info="$(pacman -Qo "${file}" 2>/dev/null)" || true ;;
        esac
        add_finding "LOW" "Low" "Filesystem" \
            "Recently modified binary: ${file}" "Package: ${pkg_info}" \
            "Verify this binary was intentionally updated."
    done <<< "${recent_bins}"
}

find_unexpected_elf_files() {
    sub_header "Unexpected ELF Files in User Writable Areas"
    local elf_files
    elf_files="$(find /tmp /var/tmp /dev/shm /home -type f -name '*.so' -o -name '*.so.*' 2>/dev/null | head -30)" || true
    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        if file "${file}" 2>/dev/null | grep -q 'ELF'; then
            add_finding "HIGH" "High" "Filesystem" \
                "ELF shared library in writable location: ${file}" "" \
                "This could be a malicious library. Investigate immediately."
        fi
    done <<< "${elf_files}"

    local elf_hidden
    elf_hidden="$(find /tmp /var/tmp /dev/shm -type f ! -name '*.txt' ! -name '*.log' ! -name '*.pid' \
        -exec file {} \; 2>/dev/null | grep 'ELF' | head -20)" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "HIGH" "High" "Filesystem" \
            "ELF file in temporary directory" "${line}" \
            "Investigate this ELF file."
    done <<< "${elf_hidden}"
}

find_scripts_writable_dirs() {
    sub_header "Scripts in Writable Directories"
    local scripts
    scripts="$(find /tmp /var/tmp /dev/shm -type f \( -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.rb' \) 2>/dev/null | head -20)" || true
    while IFS= read -r file; do
        [[ -z "${file}" ]] && continue
        add_finding "HIGH" "High" "Filesystem" \
            "Script in temporary directory: ${file}" "" \
            "Investigate this script file."
    done <<< "${scripts}"
}

check_filesystem() {
    section_header "Filesystem Analysis"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${FILESYSTEM_DB}"
    find_hidden_files
    find_hidden_dirs
    find_world_writable
    find_suid_files
    find_sgid_files
    find_capabilities
    find_tmp_executables
    find_recently_modified_binaries
    find_unexpected_elf_files
    find_scripts_writable_dirs
}

# ==============================================================================
# KERNEL ANALYSIS
# ==============================================================================
check_kernel_modules() {
    sub_header "Loaded Kernel Modules"
    if ! cmd_exists lsmod; then return 0; fi

    local modules
    modules="$(lsmod 2>/dev/null)" || true
    echo "  Loaded modules:" >> "${KERNEL_DB}"
    echo "${modules}" >> "${KERNEL_DB}"

    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        local mod_name
        mod_name="$(echo "${line}" | awk '{print $1}')"
        case "${mod_name}" in
            klmp|klmd|khook|kprobe|knark|adore|shv4|reptile|diamorphine|azazel|jynx*|vlany*)
                add_finding "CRITICAL" "Critical" "Kernel" \
                    "Known rootkit kernel module loaded: ${mod_name}" "" \
                    "CRITICAL: This is a known rootkit module. Immediate investigation required."
                ;;
        esac
    done <<< "${modules}"
}

check_modinfo_suspicious() {
    sub_header "Module Information"
    if ! cmd_exists modinfo; then return 0; fi

    local mod_dirs=(
        "/lib/modules/$(uname -r 2>/dev/null)/extra"
        "/lib/modules/$(uname -r 2>/dev/null)/updates"
        "/lib/modules/$(uname -r 2>/dev/null)/kernel"
    )

    for dir in "${mod_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' modfile; do
                local modname
                modname="$(basename "${modfile}" .ko 2>/dev/null || basename "${modfile}" .ko.xz 2>/dev/null || basename "${modfile}" .ko.zst 2>/dev/null)"
                local minfo
                minfo="$(modinfo "${modname}" 2>/dev/null)" || true
                if [[ -z "${minfo}" ]]; then
                    add_finding "MEDIUM" "Medium" "Kernel" \
                        "Kernel module without metadata: ${modfile}" "" \
                        "Verify this module is legitimate."
                fi
            done < <(find "${dir}" -name '*.ko*' -type f -print0 2>/dev/null | head -z -100)
        fi
    done
}

check_ebpf() {
    sub_header "eBPF Programs"
    if cmd_exists bpftool; then
        local bpf_out
        bpf_out="$(bpftool prog list 2>/dev/null)" || true
        if [[ -n "${bpf_out}" ]]; then
            echo "  eBPF programs:" >> "${KERNEL_DB}"
            echo "${bpf_out}" >> "${KERNEL_DB}"

            local bpf_count
            bpf_count="$(echo "${bpf_out}" | grep -c 'id ' 2>/dev/null)" || bpf_count=0
            if [[ "${bpf_count}" -gt 20 ]]; then
                add_finding "MEDIUM" "Medium" "Kernel" \
                    "High number of eBPF programs loaded: ${bpf_count}" "" \
                    "Verify eBPF programs are authorized."
            fi
        fi
    else
        debug "bpftool not available - skipping eBPF check"
    fi
}

check_sysctl_settings() {
    sub_header "Sysctl Security Settings"
    local security_sysctls=(
        "kernel.kexec_loaded"
        "kernel.dmesg_restrict"
        "kernel.kptr_restrict"
        "net.ipv4.ip_forward"
        "net.ipv4.conf.all.accept_redirects"
        "net.ipv4.conf.all.send_redirects"
        "net.ipv4.conf.all.accept_source_route"
        "net.ipv4.conf.all.rp_filter"
        "net.ipv4.tcp_syncookies"
        "kernel.unprivileged_bpf_disabled"
        "kernel.perf_event_paranoid"
        "fs.protected_hardlinks"
        "fs.protected_symlinks"
        "fs.suid_dumpable"
    )

    for sysctl in "${security_sysctls[@]}"; do
        local value
        value="$(sysctl -n "${sysctl}" 2>/dev/null)" || continue
        echo "  ${sysctl} = ${value}" >> "${KERNEL_DB}"

        case "${sysctl}" in
            kernel.kexec_loaded)
                if [[ "${value}" == "1" ]]; then
                    add_finding "HIGH" "High" "Kernel" \
                        "kexec is loaded - kernel can be replaced at runtime" "" \
                        "Disable kexec if not required."
                fi
                ;;
            kernel.dmesg_restrict)
                if [[ "${value}" == "0" ]]; then
                    add_finding "LOW" "Low" "Kernel" \
                        "dmesg is not restricted" "" \
                        "Consider enabling kernel.dmesg_restrict."
                fi
                ;;
            kernel.unprivileged_bpf_disabled)
                if [[ "${value}" == "0" ]]; then
                    add_finding "MEDIUM" "Medium" "Kernel" \
                        "Unprivileged eBPF is enabled" "" \
                        "Consider disabling unprivileged eBPF."
                fi
                ;;
            fs.suid_dumpable)
                if [[ "${value}" != "0" ]]; then
                    add_finding "MEDIUM" "Medium" "Kernel" \
                        "SUID core dumps enabled" "" \
                        "Consider disabling SUID core dumps."
                fi
                ;;
        esac
    done
}

check_kexec() {
    sub_header "Kexec Status"
    if [[ -f /sys/kernel/kexec_loaded ]]; then
        local kexec_loaded
        kexec_loaded="$(cat /sys/kernel/kexec_loaded 2>/dev/null)" || true
        if [[ "${kexec_loaded}" == "1" ]]; then
            add_finding "HIGH" "High" "Kernel" \
                "kexec kernel loaded - can be used for persistence" "" \
                "Verify kexec usage is authorized."
        fi
    fi
}

check_livepatch() {
    sub_header "Live Patch Status"
    if cmd_exists kpatch; then
        local patches
        patches="$(kpatch list 2>/dev/null)" || true
        if [[ -n "${patches}" ]]; then
            echo "  Live patches:" >> "${KERNEL_DB}"
            echo "${patches}" >> "${KERNEL_DB}"
        fi
    fi
    if [[ -d /sys/kernel/livepatch ]]; then
        local lp_modules
        lp_modules="$(ls /sys/kernel/livepatch 2>/dev/null)" || true
        if [[ -n "${lp_modules}" ]]; then
            echo "  Kernel livepatches: ${lp_modules}" >> "${KERNEL_DB}"
            debug "Live patches: ${lp_modules}"
        fi
    fi
}

check_kernel() {
    section_header "Kernel Analysis"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${KERNEL_DB}"
    check_kernel_modules
    check_modinfo_suspicious
    check_ebpf
    check_sysctl_settings
    check_kexec
    check_livepatch
}

# ==============================================================================
# SECURITY TOOLS INTEGRATION
# ==============================================================================
run_rkhunter() {
    sub_header "Rootkit Hunter (rkhunter)"
    if ! cmd_exists rkhunter; then debug "rkhunter not available"; return 0; fi

    info "Running rkhunter scan..."
    local output
    output="$(rkhunter --check --skip-keypress --report-warnings-only 2>/dev/null)" || true
    if [[ -n "${output}" ]]; then
        echo "${output}" >> "${TOOLS_DB}"
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            add_finding "HIGH" "High" "Security Tools" \
                "rkhunter warning" "${line}" \
                "Investigate rkhunter findings."
        done <<< "${output}"
    else
        success "rkhunter: No warnings"
    fi
}

run_chkrootkit() {
    sub_header "chkrootkit"
    if ! cmd_exists chkrootkit; then debug "chkrootkit not available"; return 0; fi

    info "Running chkrootkit scan..."
    local output
    output="$(chkrootkit -q 2>/dev/null)" || true
    if [[ -n "${output}" ]]; then
        echo "${output}" >> "${TOOLS_DB}"
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            if echo "${line}" | grep -qiE '(INFECTED|suspicious|WARNING|infected)'; then
                add_finding "HIGH" "High" "Security Tools" \
                    "chkrootkit finding" "${line}" \
                    "Investigate chkrootkit findings."
            fi
        done <<< "${output}"
    else
        success "chkrootkit: Clean"
    fi
}

run_lynis() {
    sub_header "Lynis"
    if ! cmd_exists lynis; then debug "lynis not available"; return 0; fi

    info "Running lynis audit..."
    local output
    output="$(lynis audit system --quiet --no-colors 2>/dev/null)" || true
    if [[ -n "${output}" ]]; then
        echo "${output}" >> "${TOOLS_DB}"
        local warnings
        warnings="$(echo "${output}" | grep -iE 'warning|vulnerability|suggestion' | head -20)" || true
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            add_finding "MEDIUM" "Medium" "Security Tools" \
                "Lynis finding" "${line}" \
                "Review Lynis recommendations."
        done <<< "${warnings}"
    fi
}

run_clamav() {
    sub_header "ClamAV"
    if ! cmd_exists clamscan; then debug "clamscan not available"; return 0; fi

    info "Running ClamAV scan on sensitive directories..."
    local output
    output="$(clamscan --recursive --infected --no-summary /tmp /var/tmp /dev/shm 2>/dev/null)" || true
    if echo "${output}" | grep -q 'FOUND'; then
        echo "${output}" >> "${TOOLS_DB}"
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            if echo "${line}" | grep -q 'FOUND'; then
                add_finding "CRITICAL" "Critical" "Security Tools" \
                    "ClamAV detected malware" "${line}" \
                    "Immediately quarantine and investigate."
            fi
        done <<< "${output}"
    else
        success "ClamAV: No threats found in temp directories"
    fi
}

run_yara() {
    sub_header "YARA"
    if ! cmd_exists yara; then debug "yara not available"; return 0; fi

    local yara_rules=""
    for rule_dir in "/etc/yara/rules" "/usr/share/yara/rules" "/var/lib/yara/rules"; do
        if [[ -d "${rule_dir}" ]]; then
            yara_rules="$(find "${rule_dir}" -name '*.yar' -o -name '*.yara' 2>/dev/null | head -10)"
            break
        fi
    done

    if [[ -z "${yara_rules}" ]]; then debug "No YARA rules found"; return 0; fi

    info "Running YARA scan on temp directories..."
    local output
    output="$(yara -r ${yara_rules} /tmp /var/tmp /dev/shm 2>/dev/null)" || true
    if [[ -n "${output}" ]]; then
        echo "${output}" >> "${TOOLS_DB}"
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            add_finding "CRITICAL" "Critical" "Security Tools" \
                "YARA rule match" "${line}" \
                "Immediately investigate matched file."
        done <<< "${output}"
    else
        success "YARA: No rule matches"
    fi
}

run_osquery() {
    sub_header "osquery"
    if ! cmd_exists osqueryi; then debug "osquery not available"; return 0; fi

    info "Running osquery queries..."
    local queries=(
        "SELECT * FROM listening_ports WHERE port NOT IN (22,80,443);"
        "SELECT * FROM processes WHERE on_disk = 0;"
        "SELECT * FROM suspicious_connections;"
    )

    for query in "${queries[@]}"; do
        local output
        output="$(osqueryi --json "${query}" 2>/dev/null)" || true
        if [[ -n "${output}" ]] && [[ "${output}" != "[]" ]]; then
            echo "Query: ${query}" >> "${TOOLS_DB}"
            echo "${output}" >> "${TOOLS_DB}"
            add_finding "MEDIUM" "Medium" "Security Tools" \
                "osquery result" "Query: ${query}\n${output}" \
                "Review osquery results."
        fi
    done
}

run_fail2ban_check() {
    sub_header "Fail2ban Status"
    if ! cmd_exists fail2ban-client; then debug "fail2ban-client not available"; return 0; fi

    local status
    status="$(fail2ban-client status 2>/dev/null)" || true
    if [[ -n "${status}" ]]; then
        echo "Fail2ban status:" >> "${TOOLS_DB}"
        echo "${status}" >> "${TOOLS_DB}"

        local jails
        jails="$(fail2ban-client status 2>/dev/null | grep 'Jail list' | sed 's/.*: //;s/,//g')" || true
        for jail in ${jails}; do
            local jail_status
            jail_status="$(fail2ban-client status "${jail}" 2>/dev/null)" || true
            if echo "${jail_status}" | grep -q 'Currently banned'; then
                local banned_count
                banned_count="$(echo "${jail_status}" | grep 'Currently banned' | awk '{print $NF}')" || banned_count="0"
                if [[ "${banned_count}" -gt 0 ]]; then
                    debug "Fail2ban jail ${jail}: ${banned_count} banned IPs"
                fi
            fi
        done
    fi
}

run_aide() {
    sub_header "AIDE"
    if ! cmd_exists aide; then debug "aide not available"; return 0; fi

    info "Running AIDE integrity check..."
    local output
    output="$(aide --check 2>&1)" || true
    if echo "${output}" | grep -qiE '(added|removed|changed)'; then
        echo "${output}" >> "${TOOLS_DB}"
        add_finding "HIGH" "High" "Security Tools" \
            "AIDE detected file changes" "$(echo "${output}" | grep -iE '(added|removed|changed)' | head -10)" \
            "Review AIDE report for unauthorized changes."
    else
        success "AIDE: No changes detected"
    fi
}

run_tripwire() {
    sub_header "Tripwire"
    if ! cmd_exists tripwire; then debug "tripwire not available"; return 0; fi

    info "Running Tripwire check..."
    local output
    output="$(tripwire --check 2>&1)" || true
    if echo "${output}" | grep -qiE '(violated|added|removed|changed)'; then
        echo "${output}" >> "${TOOLS_DB}"
        add_finding "HIGH" "High" "Security Tools" \
            "Tripwire detected violations" "$(echo "${output}" | grep -iE '(violated|added|removed|changed)' | head -10)" \
            "Review Tripwire report."
    else
        success "Tripwire: No violations"
    fi
}

run_security_tools() {
    section_header "Security Tools Integration"
    echo "  Check Time: $(date -Iseconds 2>/dev/null || date)" >> "${TOOLS_DB}"

    if [[ "${SKIP_TOOLS}" == "true" ]]; then
        info "Security tools scan skipped by user"; return 0
    fi

    run_rkhunter
    run_chkrootkit
    run_lynis
    run_clamav
    run_yara
    run_osquery
    run_fail2ban_check
    run_aide
    run_tripwire
}

# ==============================================================================
# IOC DETECTION
# ==============================================================================
detect_reverse_shells() {
    sub_header "Reverse Shell Indicators"
    if cmd_exists ps; then
        local shell_patterns
        shell_patterns="$(ps -eo args 2>/dev/null | grep -iE '(bash -i|sh -i|nc -[el]|ncat -[el]|/dev/tcp/|mkfifo|socat TCP|python -c.*socket|perl -e.*socket|ruby -r.*socket|php -r.*socket|powershell.*TCPClient|Invoke-ReverseShell)')" || true
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            if ! echo "${line}" | grep -q 'grep'; then
                add_finding "CRITICAL" "Critical" "IOC" \
                    "Possible reverse shell detected" "${line}" \
                    "CRITICAL: Immediately investigate and terminate."
            fi
        done <<< "${shell_patterns}"
    fi
}

detect_crypto_miners() {
    sub_header "Cryptominer Indicators"
    local miner_processes
    miner_processes="$(ps -eo args 2>/dev/null | grep -iE '(xmrig|cgminer|bfgminer|minerd|cpuminer| Claymore|ethminer|nanominer|t-rex|lolminer|gminer|nbminer|teamredminer|kawpow|randomx|cryptonight|stratum\+tcp|pool\.)' | grep -v grep)" || true
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        add_finding "HIGH" "High" "IOC" \
            "Possible cryptominer process detected" "${line}" \
            "Investigate and terminate if unauthorized."
    done <<< "${miner_processes}"

    if cmd_exists ps; then
        local high_cpu
        high_cpu="$(ps -eo pid,%cpu,comm,args --sort=-%cpu 2>/dev/null | awk 'NR>1 && $2 > 90 {print}')" || true
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            local comm
            comm="$(echo "${line}" | awk '{print $3}')"
            case "${comm}" in
                python*|perl*|ruby*|php*|java*|node*)
                    add_finding "MEDIUM" "Medium" "IOC" \
                        "High CPU process with script interpreter: possible miner" "${line}" \
                        "Verify this process is legitimate."
                    ;;
            esac
        done <<< "${high_cpu}"
    fi
}

detect_known_malware_names() {
    sub_header "Known Malware Names"
    local malware_names=(
        "mirai" "mozi" "hajime" "bashlite" "gafgyt" "tsunami" "kaiten"
        "musl_stubs" "kinsing" "doki" "blackcat" "lockbit"
        "conti" "revil" "ryuk" "maze" "sodinokibi" "emotet" "trickbot"
        "cobalt" "beacon" "metasploit" "meterpreter" "sliver" "havoc"
        "brute" "ratel" "brutex" "darkside" "alphv" "clop" "royal"
    )

    for name in "${malware_names[@]}"; do
        local matches
        matches="$(ps -eo comm,args 2>/dev/null | grep -i "${name}" | grep -v grep)" || true
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            add_finding "CRITICAL" "Critical" "IOC" \
                "Process matching known malware name '${name}'" "${line}" \
                "CRITICAL: Isolate and investigate immediately."
        done <<< "${matches}"
    done
}

detect_web_shells() {
    sub_header "Web Shell Detection"
    local web_dirs=()
    for d in /var/www /srv/www /usr/share/nginx /usr/share/apache2 /opt/lampp/htdocs /home/*/public_html; do
        if [[ -d "${d}" ]]; then web_dirs+=("${d}"); fi
    done

    if [[ ${#web_dirs[@]} -eq 0 ]]; then debug "No web directories found"; return 0; fi

    local webshell_patterns=(
        'eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)'
        'system\s*\(\s*\$_(POST|GET|REQUEST)'
        'passthru\s*\(\s*\$_(POST|GET|REQUEST)'
        'shell_exec\s*\(\s*\$_(POST|GET|REQUEST)'
        'base64_decode\s*\(\s*\$_(POST|GET|REQUEST)'
        'assert\s*\(\s*\$_(POST|GET|REQUEST)'
        'preg_replace\s*\(.*/e'
        'create_function\s*\('
        'call_user_func\s*('
        '\$_FILES'
        'move_uploaded_file'
        '<\?php.*\$_(POST|GET|REQUEST|COOKIE)'
    )

    for dir in "${web_dirs[@]}"; do
        for pattern in "${webshell_patterns[@]}"; do
            local matches
            matches="$(grep -rl -E "${pattern}" "${dir}" --include='*.php' 2>/dev/null | head -10)" || true
            while IFS= read -r file; do
                [[ -z "${file}" ]] && continue
                add_finding "CRITICAL" "Critical" "IOC" \
                    "Possible web shell: ${file}" "Pattern: ${pattern}" \
                    "CRITICAL: Quarantine and investigate this file."
            done <<< "${matches}"
        done
    done
}

detect_suspicious_cron_ioc() {
    sub_header "IOC: Suspicious Cron Jobs"
    local cron_patterns=(
        'curl.*\|.*sh'
        'wget.*\|.*sh'
        'curl.*-o.*/tmp/'
        'wget.*-O.*/tmp/'
        'base64 -d.*\|.*sh'
        'echo.*base64.*\|.*bash'
        '/dev/tcp/'
        'mkfifo.*pipe'
        'nc -l'
        'ncat -l'
        'socat.*TCP-LISTEN'
    )

    local cron_locations=("/etc/cron.d" "/etc/crontab" "/var/spool/cron/crontabs")

    for loc in "${cron_locations[@]}"; do
        if [[ -e "${loc}" ]]; then
            for pattern in "${cron_patterns[@]}"; do
                local matches
                matches="$(grep -r -E "${pattern}" "${loc}" 2>/dev/null)" || true
                while IFS= read -r line; do
                    [[ -z "${line}" ]] && continue
                    add_finding "CRITICAL" "Critical" "IOC" \
                        "Known malicious cron pattern detected" "${line}" \
                        "CRITICAL: Remove unauthorized cron job immediately."
                done <<< "${matches}"
            done
        fi
    done
}

detect_suspicious_systemd_ioc() {
    sub_header "IOC: Suspicious Systemd Services"
    if ! cmd_exists systemctl; then return 0; fi

    local suspicious_names=(
        "update" "system-update" "service" "daemon" "monitor"
        "watcher" "helper" "manager" "worker" "scheduler"
        "crypto" "miner" "pool" "stratum"
    )

    local custom_services
    custom_services="$(find /etc/systemd/system -name '*.service' -type f 2>/dev/null)" || true
    while IFS= read -r svc; do
        [[ -z "${svc}" ]] && continue
        local svc_name
        svc_name="$(basename "${svc}" .service)"
        for name in "${suspicious_names[@]}"; do
            if echo "${svc_name,,}" | grep -q "${name}"; then
                local content
                content="$(cat "${svc}" 2>/dev/null)" || continue
                add_finding "HIGH" "High" "IOC" \
                    "Suspiciously named systemd service: ${svc_name}" "File: ${svc}\n$(echo "${content}" | grep -E '^(ExecStart|Description)')" \
                    "Investigate this service."
                break
            fi
        done
    done <<< "${custom_services}"
}

detect_unexpected_startup_ioc() {
    sub_header "IOC: Unexpected Startup Items"
    local startup_locations=(
        "/etc/init.d" "/etc/rc.local" "/etc/systemd/system"
        "/etc/cron.d" "/etc/profile.d"
    )

    for loc in "${startup_locations[@]}"; do
        if [[ -d "${loc}" ]]; then
            while IFS= read -r -d '' file; do
                local mtime
                mtime="$(stat -c '%Y' "${file}" 2>/dev/null || stat -f '%m' "${file}" 2>/dev/null || echo "0")"
                local now
                now="$(date +%s)"
                local age_days=$(( (now - mtime) / 86400 ))
                if [[ "${age_days}" -lt 7 ]]; then
                    local content
                    content="$(cat "${file}" 2>/dev/null)" || continue
                    if echo "${content}" | grep -qiE '(curl|wget|bash|nc |base64|/dev/tcp|/tmp/)'; then
                        add_finding "HIGH" "High" "IOC" \
                            "Recently created/modified startup file with suspicious content: ${file}" \
                            "Age: ${age_days} days" \
                            "Investigate this file."
                    fi
                fi
            done < <(find "${loc}" -type f -mtime -7 -print0 2>/dev/null)
        fi
    done
}

detect_hidden_processes() {
    sub_header "IOC: Hidden Processes"
    if cmd_exists ps; then
        local ps_pids
        ps_pids="$(ps -eo pid --no-headers 2>/dev/null | sort -n)" || true
        local proc_pids
        proc_pids="$(ls -d /proc/[0-9]* 2>/dev/null | sed 's|/proc/||' | sort -n)" || true

        local hidden
        hidden="$(comm -23 <(echo "${proc_pids}") <(echo "${ps_pids}") 2>/dev/null)" || true
        while IFS= read -r pid; do
            [[ -z "${pid}" ]] && continue
            if [[ -f "/proc/${pid}/cmdline" ]]; then
                local cmdline
                cmdline="$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null)" || cmdline=""
                if [[ -n "${cmdline}" ]]; then
                    add_finding "HIGH" "High" "IOC" \
                        "Possible hidden process: PID ${pid}" "Cmdline: ${cmdline}" \
                        "This process exists in /proc but not in ps output."
                fi
            fi
        done <<< "${hidden}"
    fi
}

detect_hidden_users() {
    sub_header "IOC: Hidden Users"
    while IFS=: read -r user _ uid _ _ home _; do
        if [[ "${uid}" -ge 1000 ]] && [[ ! -d "${home}" ]] && [[ "${home}" != "/nonexistent" ]] && [[ "${home}" != "/" ]]; then
            add_finding "MEDIUM" "Medium" "IOC" \
                "User ${user} (UID ${uid}) has non-existent home directory: ${home}" "" \
                "Verify this user is legitimate."
        fi
    done < /etc/passwd

    while IFS=: read -r user _ uid _ _ _ _; do
        if [[ "${uid}" -ge 1000 ]] && [[ -f /etc/shadow ]]; then
            if ! grep -q "^${user}:" /etc/shadow 2>/dev/null; then
                add_finding "MEDIUM" "Medium" "IOC" \
                    "User ${user} exists in passwd but not in shadow" "" \
                    "Verify this user configuration."
            fi
        fi
    done < /etc/passwd
}

detect_suspicious_ssh_keys() {
    sub_header "IOC: Suspicious SSH Keys"
    for keyfile in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
        [[ -f "${keyfile}" ]] || continue
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            [[ "${line}" =~ ^# ]] && continue

            local key_type
            key_type="$(echo "${line}" | awk '{print $1}')"
            local key_data
            key_data="$(echo "${line}" | awk '{print $2}')"

            case "${key_type}" in
                ssh-rsa)
                    local key_len
                    key_len="${#key_data}"
                    if [[ "${key_len}" -lt 300 ]]; then
                        add_finding "MEDIUM" "Medium" "IOC" \
                            "Weak RSA key in ${keyfile}" "Key length appears to be less than 2048 bits" \
                            "Replace with a stronger key."
                    fi
                    ;;
                ssh-dss)
                    add_finding "MEDIUM" "Medium" "IOC" \
                        "Deprecated DSA key in ${keyfile}" "" \
                        "Replace DSA key with Ed25519 or RSA."
                    ;;
            esac
        done < "${keyfile}"
    done
}

detect_unexpected_listening_ioc() {
    sub_header "IOC: Unexpected Listening Services"
    if ! cmd_exists ss; then return 0; fi

    local listeners
    listeners="$(ss -tlnp 2>/dev/null | awk 'NR>1')" || true

    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        local port
        port="$(echo "${line}" | grep -oE '[0-9]+$' | head -1)" || continue

        case "${port}" in
            4444|5555|6666|6667|7777|8888|9999|31337|12345|1337|4443|5554|10000|10001|1234|2345|3456|4567|5678|6789)
                add_finding "HIGH" "High" "IOC" \
                    "Service listening on known suspicious port: ${port}" "${line}" \
                    "Investigate this listener."
                ;;
        esac
    done <<< "${listeners}"
}

detect_unexpected_capabilities_ioc() {
    sub_header "IOC: Unexpected Capabilities"
    if ! cmd_exists getcap; then return 0; fi

    local cap_files
    cap_files="$(getcap -r / 2>/dev/null)" || true

    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        if echo "${line}" | grep -qiE 'cap_setuid|cap_setgid'; then
            local fname
            fname="$(echo "${line}" | awk '{print $1}')"
            case "$(basename "${fname}")" in
                sudo|su|newgrp|chsh|chfn|gpasswd|passwd|pkexec)
                    debug "Known setuid/setgid capability: ${fname}"
                    ;;
                *)
                    add_finding "HIGH" "High" "IOC" \
                        "File with setuid/setgid capability: ${line}" "" \
                        "Verify this capability is authorized."
                    ;;
            esac
        fi
    done <<< "${cap_files}"
}

detect_unexpected_kernel_modules_ioc() {
    sub_header "IOC: Unexpected Kernel Modules"
    local rootkit_modules=(
        "adore" "adore-ng" "knark" "suckit" "shv4" "shv5" "reptile"
        "diamorphine" "azazel" "jynx" "jynx2" "vlany" "bdvl" "libprocesshider"
        "krootkit" "phide" "azazel" "modify" "rkdump" "vnlpe" "azazel"
    )

    if cmd_exists lsmod; then
        for mod in "${rootkit_modules[@]}"; do
            if lsmod 2>/dev/null | grep -q "^${mod}"; then
                add_finding "CRITICAL" "Critical" "IOC" \
                    "Known rootkit module loaded: ${mod}" "" \
                    "CRITICAL: Immediate investigation required."
            fi
        done
    fi

    local unusual_mod_paths
    unusual_mod_paths="$(find /tmp /var/tmp /dev/shm /root /home -name '*.ko' -o -name '*.ko.xz' -o -name '*.ko.zst' 2>/dev/null | head -10)" || true
    while IFS= read -r modpath; do
        [[ -z "${modpath}" ]] && continue
        add_finding "CRITICAL" "Critical" "IOC" \
            "Kernel module in unusual location: ${modpath}" "" \
            "CRITICAL: Investigate immediately."
    done <<< "${unusual_mod_paths}"
}

detect_recent_persistence_ioc() {
    sub_header "IOC: Recent Persistence Changes"
    local persistence_locations=(
        "/etc/cron.d" "/etc/cron.daily" "/etc/cron.hourly"
        "/etc/systemd/system" "/etc/init.d" "/etc/profile.d"
        "/etc/ld.so.conf.d" "/etc/modules-load.d"
        "/etc/NetworkManager/dispatcher.d"
        "/etc/udev/rules.d"
    )

    for loc in "${persistence_locations[@]}"; do
        if [[ -d "${loc}" ]]; then
            while IFS= read -r -d '' file; do
                local mtime
                mtime="$(stat -c '%Y' "${file}" 2>/dev/null || stat -f '%m' "${file}" 2>/dev/null || echo "0")"
                local now
                now="$(date +%s)"
                local age_hours=$(( (now - mtime) / 3600 ))
                if [[ "${age_hours}" -lt 24 ]]; then
                    add_finding "LOW" "Low" "IOC" \
                        "Recently modified persistence file: ${file}" "Modified ${age_hours} hours ago" \
                        "Verify this change was authorized."
                fi
            done < <(find "${loc}" -type f -mtime -1 -print0 2>/dev/null)
        fi
    done
}

detect_iocs() {
    section_header "IOC Detection"
    detect_reverse_shells
    detect_crypto_miners
    detect_known_malware_names
    detect_web_shells
    detect_suspicious_cron_ioc
    detect_suspicious_systemd_ioc
    detect_unexpected_startup_ioc
    detect_hidden_processes
    detect_hidden_users
    detect_suspicious_ssh_keys
    detect_unexpected_listening_ioc
    detect_unexpected_capabilities_ioc
    detect_unexpected_kernel_modules_ioc
    detect_recent_persistence_ioc
}

# ==============================================================================
# BEHAVIORAL ANALYSIS / CORRELATION
# ==============================================================================
correlate_findings() {
    section_header "Behavioral Correlation Analysis"

    local -a critical_findings=()
    local -a high_findings=()
    local -a medium_findings=()
    local -a low_findings=()

    if [[ ! -s "${FINDINGS_DB}" ]]; then
        info "No findings to correlate"; return 0
    fi

    while IFS=$'\t' read -r timestamp severity confidence category description detail recommendation _; do
        [[ -z "${severity}" ]] && continue
        case "${severity}" in
            CRITICAL) critical_findings+=("${category}|${description}") ;;
            HIGH)     high_findings+=("${category}|${description}") ;;
            MEDIUM)   medium_findings+=("${category}|${description}") ;;
            LOW)      low_findings+=("${category}|${description}") ;;
        esac
    done < "${FINDINGS_DB}"

    local has_modified_pkg="false"
    local has_suspicious_proc="false"
    local has_persistence="false"
    local has_network_suspicious="false"
    local has_deleted_exec="false"
    local has_root_indicator="false"

    for finding in "${high_findings[@]}" "${critical_findings[@]}"; do
        local cat="${finding%%|*}"
        case "${cat}" in
            "Package Integrity") has_modified_pkg="true" ;;
            "Processes")         has_suspicious_proc="true" ;;
            "Persistence")       has_persistence="true" ;;
            "Network")           has_network_suspicious="true" ;;
        esac
    done

    for finding in "${critical_findings[@]}"; do
        local desc="${finding#*|}"
        if echo "${desc}" | grep -qi "deleted"; then
            has_deleted_exec="true"
        fi
        if echo "${desc}" | grep -qi "uid 0\|root"; then
            has_root_indicator="true"
        fi
    done

    if [[ "${has_modified_pkg}" == "true" ]] && [[ "${has_suspicious_proc}" == "false" ]] && \
       [[ "${has_persistence}" == "false" ]] && [[ "${has_network_suspicious}" == "false" ]]; then
        debug "Correlation: Modified package only - no escalation needed"
    fi

    if [[ "${has_modified_pkg}" == "true" ]] && [[ "${has_suspicious_proc}" == "true" ]] && \
       [[ "${has_persistence}" == "false" ]]; then
        add_finding "MEDIUM" "High" "Correlation" \
            "Modified package + suspicious process detected" \
            "Multiple indicators suggest possible compromise" \
            "Increase monitoring and investigate both findings together."
    fi

    if [[ "${has_modified_pkg}" == "true" ]] && [[ "${has_persistence}" == "true" ]] && \
       [[ "${has_network_suspicious}" == "true" ]]; then
        add_finding "HIGH" "High" "Correlation" \
            "Package modification + persistence + suspicious network activity" \
            "Strong correlation of compromise indicators" \
            "Assume breach. Isolate system and begin full investigation."
    fi

    if [[ "${has_persistence}" == "true" ]] && [[ "${has_deleted_exec}" == "true" ]] && \
       [[ "${has_network_suspicious}" == "true" ]] && [[ "${has_root_indicator}" == "true" ]]; then
        add_finding "CRITICAL" "Critical" "Correlation" \
            "Full compromise pattern: persistence + deleted executable + C2 + root" \
            "All indicators of active compromise with root-level access" \
            "CRITICAL: Isolate system immediately. Preserve evidence. Engage incident response team."
    fi

    info "Correlation analysis complete"
}

# ==============================================================================
# REPORT GENERATION
# ==============================================================================
generate_json_report() {
    sub_header "Generating JSON Report"
    local script_end_epoch
    script_end_epoch="$(date +%s)"
    local duration=$(( script_end_epoch - SCRIPT_START_EPOCH ))

    local env_json proc_json net_json fs_json kern_json pkg_json usr_json pers_json tools_json
    env_json="$(cat "${ENVIRONMENT_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || env_json=""
    proc_json="$(cat "${PROCESSES_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || proc_json=""
    net_json="$(cat "${NETWORK_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || net_json=""
    fs_json="$(cat "${FILESYSTEM_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || fs_json=""
    kern_json="$(cat "${KERNEL_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || kern_json=""
    pkg_json="$(cat "${PACKAGES_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || pkg_json=""
    usr_json="$(cat "${USERS_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || usr_json=""
    pers_json="$(cat "${PERSISTENCE_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || pers_json=""
    tools_json="$(cat "${TOOLS_DB}" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')" || tools_json=""

    local start_time end_time
    start_time="$(date -Iseconds 2>/dev/null || date)"
    end_time="$(date -Iseconds 2>/dev/null || date)"

    cat > "${JSON_REPORT}" << JSONEOF
{
  "scan_metadata": {
    "script_name": "${SCRIPT_NAME}",
    "script_version": "1.0.0",
    "author": "Made with love by Adil Shafiq",
    "start_time": "${start_time}",
    "end_time": "${end_time}",
    "duration_seconds": ${duration},
    "hostname": "${HOSTNAME_VAL}",
    "pid": ${SCRIPT_PID}
  },
  "environment": {
    "distribution": "${DISTRO_PRETTY}",
    "distro_id": "${DISTRO_ID}",
    "distro_version": "${DISTRO_VERSION}",
    "kernel": "${KERNEL_VERSION}",
    "architecture": "${KERNEL_ARCH}",
    "virtualization": "${VIRTUALIZATION}",
    "container": "${CONTAINER_TYPE}",
    "timezone": "${TIMEZONE_VAL}",
    "package_manager": "${PKG_MANAGER}",
    "internet_available": "${INTERNET_AVAILABLE}",
    "offline_mode": "${OFFLINE_MODE}"
  },
  "summary": {
    "total_findings": ${FINDING_COUNT},
    "critical": ${CRITICAL_COUNT},
    "high": ${HIGH_COUNT},
    "medium": ${MEDIUM_COUNT},
    "low": ${LOW_COUNT},
    "info": ${INFO_COUNT}
  },
  "findings": [
JSONEOF

    local first="true"
    if [[ -s "${FINDINGS_DB}" ]]; then
        while IFS=$'\t' read -r timestamp severity confidence category description detail recommendation _; do
            [[ -z "${severity}" ]] && continue
            if [[ "${first}" == "true" ]]; then
                first="false"
            else
                echo "," >> "${JSON_REPORT}"
            fi
            cat >> "${JSON_REPORT}" << JFINDING
    {
      "timestamp": "${timestamp}",
      "severity": "${severity}",
      "confidence": "${confidence}",
      "category": "${category}",
      "description": "${description}",
      "detail": "${detail}",
      "recommendation": "${recommendation}"
    }
JFINDING
        done < "${FINDINGS_DB}"
    fi

    cat >> "${JSON_REPORT}" << JSONEOF
  ],
  "data_files": {
    "environment": "${env_json}",
    "processes": "${proc_json}",
    "network": "${net_json}",
    "filesystem": "${fs_json}",
    "kernel": "${kern_json}",
    "packages": "${pkg_json}",
    "users": "${usr_json}",
    "persistence": "${pers_json}",
    "tools": "${tools_json}"
  }
}
JSONEOF

    debug "JSON report written to ${JSON_REPORT}"
}

generate_html_report() {
    sub_header "Generating HTML Report"
    local script_end_epoch
    script_end_epoch="$(date +%s)"
    local duration=$(( script_end_epoch - SCRIPT_START_EPOCH ))
    local duration_min=$(( duration / 60 ))
    local duration_sec=$(( duration % 60 ))
    local scan_date
    scan_date="$(date)"

    cat > "${HTML_REPORT}" << HTMLEOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IOC Scan Report - ${HOSTNAME_VAL}</title>
<style>
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; color: #333; }
.container { max-width: 1200px; margin: 0 auto; }
h1 { color: #1a1a2e; border-bottom: 3px solid #16213e; padding-bottom: 10px; }
h2 { color: #16213e; margin-top: 30px; }
.header-info { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin: 20px 0; }
.summary-card { padding: 15px; border-radius: 8px; text-align: center; color: #fff; }
.summary-card.critical { background: #dc3545; }
.summary-card.high { background: #fd7e14; }
.summary-card.medium { background: #ffc107; color: #333; }
.summary-card.low { background: #28a745; }
.summary-card.info { background: #17a2b8; }
.summary-card.total { background: #6c757d; }
.summary-card .number { font-size: 2em; font-weight: bold; }
.summary-card .label { font-size: 0.9em; }
.finding { background: #fff; padding: 15px; margin: 10px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); border-left: 4px solid #ccc; }
.finding.CRITICAL { border-left-color: #dc3545; }
.finding.HIGH { border-left-color: #fd7e14; }
.finding.MEDIUM { border-left-color: #ffc107; }
.finding.LOW { border-left-color: #28a745; }
.finding.INFO { border-left-color: #17a2b8; }
.finding .severity { display: inline-block; padding: 2px 8px; border-radius: 4px; color: #fff; font-size: 0.8em; font-weight: bold; }
.finding.CRITICAL .severity { background: #dc3545; }
.finding.HIGH .severity { background: #fd7e14; }
.finding.MEDIUM .severity { background: #ffc107; color: #333; }
.finding.LOW .severity { background: #28a745; }
.finding.INFO .severity { background: #17a2b8; }
.finding .confidence { display: inline-block; padding: 2px 8px; border-radius: 4px; background: #e9ecef; font-size: 0.8em; margin-left: 5px; }
.finding .category { color: #666; font-size: 0.9em; }
.finding .description { margin: 10px 0; }
.finding .detail { background: #f8f9fa; padding: 10px; border-radius: 4px; font-family: monospace; font-size: 0.85em; white-space: pre-wrap; word-break: break-all; margin: 10px 0; }
.finding .recommendation { background: #e7f3ff; padding: 10px; border-radius: 4px; font-size: 0.9em; }
.env-table { width: 100%; border-collapse: collapse; margin: 10px 0; }
.env-table th, .env-table td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #ddd; }
.env-table th { background: #16213e; color: #fff; }
.env-table tr:nth-child(even) { background: #f8f9fa; }
.footer { margin-top: 30px; padding: 20px; text-align: center; color: #666; font-size: 0.9em; }
</style>
</head>
<body>
<div class="container">
<h1>Linux IOC Scan Report</h1>
<div class="header-info">
<table class="env-table">
<tr><th>Host</th><td>${HOSTNAME_VAL}</td><th>Distribution</th><td>${DISTRO_PRETTY}</td></tr>
<tr><th>Kernel</th><td>${KERNEL_VERSION}</td><th>Architecture</th><td>${KERNEL_ARCH}</td></tr>
<tr><th>Virtualization</th><td>${VIRTUALIZATION}</td><th>Container</th><td>${CONTAINER_TYPE}</td></tr>
<tr><th>Package Manager</th><td>${PKG_MANAGER}</td><th>Timezone</th><td>${TIMEZONE_VAL}</td></tr>
<tr><th>Scan Duration</th><td>${duration_min}m ${duration_sec}s</td><th>Mode</th><td>${OFFLINE_MODE}</td></tr>
</table>
</div>

<h2>Summary</h2>
<div class="summary-grid">
<div class="summary-card total"><div class="number">${FINDING_COUNT}</div><div class="label">Total Findings</div></div>
<div class="summary-card critical"><div class="number">${CRITICAL_COUNT}</div><div class="label">Critical</div></div>
<div class="summary-card high"><div class="number">${HIGH_COUNT}</div><div class="label">High</div></div>
<div class="summary-card medium"><div class="number">${MEDIUM_COUNT}</div><div class="label">Medium</div></div>
<div class="summary-card low"><div class="number">${LOW_COUNT}</div><div class="label">Low</div></div>
<div class="summary-card info"><div class="number">${INFO_COUNT}</div><div class="label">Info</div></div>
</div>

<h2>Findings</h2>
HTMLEOF

    if [[ -s "${FINDINGS_DB}" ]]; then
        while IFS=$'\t' read -r timestamp severity confidence category description detail recommendation _; do
            [[ -z "${severity}" ]] && continue
            local safe_detail
            safe_detail="$(echo "${detail}" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' 2>/dev/null)" || safe_detail=""
            local safe_desc
            safe_desc="$(echo "${description}" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' 2>/dev/null)" || safe_desc=""
            local safe_rec
            safe_rec="$(echo "${recommendation}" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' 2>/dev/null)" || safe_rec=""

            cat >> "${HTML_REPORT}" << HTMLFINDING
<div class="finding ${severity}">
<span class="severity">${severity}</span>
<span class="confidence">${confidence}</span>
<span class="category">${category}</span>
<span style="float:right;font-size:0.8em;color:#999;">${timestamp}</span>
<div class="description">${safe_desc}</div>
HTMLFINDING
            if [[ -n "${safe_detail}" ]]; then
                echo "<div class=\"detail\">${safe_detail}</div>" >> "${HTML_REPORT}"
            fi
            echo "<div class=\"recommendation\"><strong>Recommendation:</strong> ${safe_rec}</div>" >> "${HTML_REPORT}"
            echo "</div>" >> "${HTML_REPORT}"
        done < "${FINDINGS_DB}"
    else
        echo "<p>No findings.</p>" >> "${HTML_REPORT}"
    fi

    cat >> "${HTML_REPORT}" << HTMLEND
<div class="footer">
<p>Generated by ${SCRIPT_NAME} v1.0.0 on ${scan_date}</p>
<p>Made with love by Adil Shafiq</p>
<p>This report is for incident response purposes only.</p>
</div>
</div>
</body>
</html>
HTMLEND

    debug "HTML report written to ${HTML_REPORT}"
}

generate_text_report() {
    sub_header "Generating Text Report"
    local script_end_epoch
    script_end_epoch="$(date +%s)"
    local duration=$(( script_end_epoch - SCRIPT_START_EPOCH ))
    local duration_min=$(( duration / 60 ))
    local duration_sec=$(( duration % 60 ))
    local scan_date
    scan_date="$(date)"

    {
        echo "================================================================================"
        echo "                    LINUX IOC SCAN REPORT"
        echo "================================================================================"
        echo ""
        echo "Host:            ${HOSTNAME_VAL}"
        echo "Distribution:    ${DISTRO_PRETTY}"
        echo "Kernel:          ${KERNEL_VERSION}"
        echo "Architecture:    ${KERNEL_ARCH}"
        echo "Virtualization:  ${VIRTUALIZATION}"
        echo "Container:       ${CONTAINER_TYPE}"
        echo "Package Manager: ${PKG_MANAGER}"
        echo "Timezone:        ${TIMEZONE_VAL}"
        echo "Scan Duration:   ${duration_min}m ${duration_sec}s"
        echo "Scan Mode:       $(if [[ "${OFFLINE_MODE}" == "true" ]]; then echo "Offline"; else echo "Online"; fi)"
        echo "Generated:       ${scan_date}"
        echo ""
        echo "================================================================================"
        echo "                         SUMMARY"
        echo "================================================================================"
        echo ""
        echo "  Total Findings:  ${FINDING_COUNT}"
        echo "  Critical:        ${CRITICAL_COUNT}"
        echo "  High:            ${HIGH_COUNT}"
        echo "  Medium:          ${MEDIUM_COUNT}"
        echo "  Low:             ${LOW_COUNT}"
        echo "  Info:            ${INFO_COUNT}"
        echo ""
        echo "================================================================================"
        echo "                       FINDINGS"
        echo "================================================================================"
        echo ""

        if [[ -s "${FINDINGS_DB}" ]]; then
            local fnum=0
            while IFS=$'\t' read -r timestamp severity confidence category description detail recommendation _; do
                [[ -z "${severity}" ]] && continue
                ((fnum++)) || true
                echo "--------------------------------------------------------------------------------"
                echo "  #${fnum} [${severity}] (${confidence}) ${category}"
                echo "  Time: ${timestamp}"
                echo "  Description: ${description}"
                if [[ -n "${detail}" ]]; then
                    echo "  Detail:"
                    echo "${detail}" | sed 's/^/    /'
                fi
                echo "  Recommendation: ${recommendation}"
                echo ""
            done < "${FINDINGS_DB}"
        else
            echo "  No findings."
            echo ""
        fi

        echo "================================================================================"
        echo "                    RAW DATA"
        echo "================================================================================"
        echo ""

        for db_label in "ENVIRONMENT" "PROCESSES" "NETWORK" "FILESYSTEM" "KERNEL" "PACKAGES" "USERS" "PERSISTENCE" "TOOLS"; do
            local db_file="${SCAN_TMPDIR}/$(echo "${db_label}" | tr '[:upper:]' '[:lower:]').db"
            if [[ -s "${db_file}" ]]; then
                echo "--------------------------------------------------------------------------------"
                echo "  ${db_label}"
                echo "--------------------------------------------------------------------------------"
                cat "${db_file}"
                echo ""
            fi
        done

        echo "================================================================================"
        echo "               Made with love by Adil Shafiq"
        echo "                    END OF REPORT"
        echo "================================================================================"
    } > "${TEXT_REPORT}"

    debug "Text report written to ${TEXT_REPORT}"
}

print_terminal_summary() {
    if [[ "${QUIET_MODE}" == "true" ]]; then return 0; fi

    echo ""
    echo -e "${C_BOLD}${C_BLUE}════════════════════════════════════════════════════════════════════${C_RESET}"
    echo -e "${C_BOLD}${C_BLUE}                        SCAN SUMMARY${C_RESET}"
    echo -e "${C_BOLD}${C_BLUE}════════════════════════════════════════════════════════════════════${C_RESET}"
    echo ""
    echo -e "  Host:            ${C_BOLD}${HOSTNAME_VAL}${C_RESET}"
    echo -e "  Distribution:    ${DISTRO_PRETTY}"
    echo -e "  Kernel:          ${KERNEL_VERSION}"
    echo -e "  Architecture:    ${KERNEL_ARCH}"
    echo -e "  Virtualization:  ${VIRTUALIZATION}"
    echo -e "  Container:       ${CONTAINER_TYPE}"
    echo ""

    echo -e "  ${C_BOLD}Findings:${C_RESET}"
    echo -e "    Total:    ${C_BOLD}${FINDING_COUNT}${C_RESET}"
    echo -e "    Critical: ${C_RED}${C_BOLD}${CRITICAL_COUNT}${C_RESET}"
    echo -e "    High:     ${C_RED}${HIGH_COUNT}${C_RESET}"
    echo -e "    Medium:   ${C_YELLOW}${MEDIUM_COUNT}${C_RESET}"
    echo -e "    Low:      ${C_GREEN}${LOW_COUNT}${C_RESET}"
    echo -e "    Info:     ${C_CYAN}${INFO_COUNT}${C_RESET}"
    echo ""

    if [[ "${CRITICAL_COUNT}" -gt 0 ]]; then
        echo -e "  ${C_RED}${C_BOLD}⚠ CRITICAL findings detected - Immediate action required!${C_RESET}"
    elif [[ "${HIGH_COUNT}" -gt 0 ]]; then
        echo -e "  ${C_RED}⚠ HIGH findings detected - Urgent investigation recommended${C_RESET}"
    elif [[ "${MEDIUM_COUNT}" -gt 0 ]]; then
        echo -e "  ${C_YELLOW}● MEDIUM findings detected - Review recommended${C_RESET}"
    elif [[ "${LOW_COUNT}" -gt 0 ]]; then
        echo -e "  ${C_GREEN}● LOW findings detected - Minor issues found${C_RESET}"
    else
        echo -e "  ${C_GREEN}${C_BOLD}✓ No significant findings detected${C_RESET}"
    fi

    echo ""
    echo -e "  Reports saved to:"
    echo -e "    JSON: ${C_CYAN}${JSON_REPORT}${C_RESET}"
    echo -e "    HTML: ${C_CYAN}${HTML_REPORT}${C_RESET}"
    echo -e "    Text: ${C_CYAN}${TEXT_REPORT}${C_RESET}"
    echo -e "    Log:  ${C_CYAN}${LOG_FILE}${C_RESET}"
    echo ""
    echo -e "  ${C_DIM}Made with love by Adil Shafiq${C_RESET}"
    echo ""
    echo -e "${C_BOLD}${C_BLUE}════════════════════════════════════════════════════════════════════${C_RESET}"
}

generate_reports() {
    section_header "Report Generation"
    generate_json_report
    generate_html_report
    generate_text_report
    print_terminal_summary
}

# ==============================================================================
# ARGUMENT PARSING
# ==============================================================================
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --help|-h)
                echo "Usage: ${SCRIPT_NAME} [OPTIONS]"
                echo ""
                echo "Options:"
                echo "  --install-tools    Install missing optional security tools (requires internet)"
                echo "  --skip-tools       Skip security tools integration"
                echo "  --skip-network     Skip network analysis"
                echo "  --offline          Force offline mode"
                echo "  --verbose, -v      Enable verbose output"
                echo "  --quiet, -q        Quiet mode (minimal output)"
                echo "  --no-color         Disable colorized output"
                echo "  --output-dir DIR   Specify output directory for reports"
                echo "  --help, -h         Show this help"
                echo ""
                echo "Examples:"
                echo "  ${SCRIPT_NAME}                           # Standard scan"
                echo "  ${SCRIPT_NAME} --install-tools --verbose  # Full scan with tool installation"
                echo "  ${SCRIPT_NAME} --offline --quiet          # Offline quiet scan"
                exit 0
                ;;
            --install-tools)
                INSTALL_TOOLS="true"
                shift
                ;;
            --skip-tools)
                SKIP_TOOLS="true"
                shift
                ;;
            --skip-network)
                SKIP_NETWORK="true"
                shift
                ;;
            --offline)
                OFFLINE_MODE="true"
                INTERNET_AVAILABLE="false"
                shift
                ;;
            --verbose|-v)
                VERBOSE_MODE="true"
                shift
                ;;
            --quiet|-q)
                QUIET_MODE="true"
                shift
                ;;
            --no-color)
                NO_COLOR="true"
                shift
                ;;
            --output-dir)
                if [[ $# -lt 2 ]]; then
                    error "--output-dir requires a directory argument"
                    exit 1
                fi
                local custom_dir="$2"
                if [[ ! -d "${custom_dir}" ]]; then
                    mkdir -p "${custom_dir}" 2>/dev/null || {
                        error "Cannot create output directory: ${custom_dir}"
                        exit 1
                    }
                fi
                shift 2
                ;;
            *)
                error "Unknown option: $1"
                echo "Use --help for usage information"
                exit 1
                ;;
        esac
    done
}

# ==============================================================================
# PRIVILEGE CHECK
# ==============================================================================
check_privileges() {
    if [[ "$(id -u)" -ne 0 ]]; then
        warn "Not running as root - some checks will be limited"
        warn "For a complete scan, run: sudo ${SCRIPT_NAME} $*"
        log_warn "Running without root privileges"
    else
        debug "Running with root privileges"
    fi
}

# ==============================================================================
# CLEANUP
# ==============================================================================
cleanup() {
    local exit_code=$?
    if [[ "${exit_code}" -eq 0 ]]; then
        debug "Cleanup complete"
    fi
    return 0
}

# ==============================================================================
# MAIN FUNCTION
# ==============================================================================
main() {
    init_colors
    parse_args "$@"
    check_privileges "$@"

    if [[ "${QUIET_MODE}" != "true" ]]; then
        echo -e "${C_BOLD}${C_BLUE}╔══════════════════════════════════════════════════════════════════╗${C_RESET}"
        echo -e "${C_BOLD}${C_BLUE}║           Universal Linux IOC Scanner v1.0.0                    ║${C_RESET}"
        echo -e "${C_BOLD}${C_BLUE}║           Incident Response & Security Auditing                  ║${C_RESET}"
        echo -e "${C_BOLD}${C_BLUE}║           Made with love by Adil Shafiq                         ║${C_RESET}"
        echo -e "${C_BOLD}${C_BLUE}╚══════════════════════════════════════════════════════════════════╝${C_RESET}"
        echo ""
    fi

    log_info "Scan started"

    check_environment
    check_internet
    install_optional_tools
    check_package_integrity
    check_user_security
    check_persistence
    check_processes
    check_network
    check_filesystem
    check_kernel
    run_security_tools
    detect_iocs
    correlate_findings
    generate_reports

    log_info "Scan completed. Total findings: ${FINDING_COUNT}"

    if [[ "${CRITICAL_COUNT}" -gt 0 ]]; then
        exit 3
    elif [[ "${HIGH_COUNT}" -gt 0 ]]; then
        exit 2
    elif [[ "${MEDIUM_COUNT}" -gt 0 ]]; then
        exit 1
    else
        exit 0
    fi
}

# ==============================================================================
# ENTRY POINT
# ==============================================================================
main "$@"
