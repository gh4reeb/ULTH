#!/usr/bin/env bash
# ==============================================================================
# Test Runner for ULTH
# ==============================================================================
# Description: Execute all unit and integration tests
# Usage: ./tests/run_tests.sh [options]
#   Options:
#     --unit        Run only unit tests
#     --integration Run only integration tests
#     --verbose     Enable verbose output
#     --help        Show this help message
# ==============================================================================

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "${SCRIPT_DIR}")"
TEST_TYPE="${1:-all}"
VERBOSE="${VERBOSE:-false}"
TEST_COUNT=0
PASS_COUNT=0
FAIL_COUNT=0

# Colors
readonly C_RED='\033[0;31m'
readonly C_GREEN='\033[0;32m'
readonly C_YELLOW='\033[0;33m'
readonly C_BLUE='\033[0;34m'
readonly C_CYAN='\033[0;36m'
readonly C_RESET='\033[0m'
readonly C_BOLD='\033[1m'

# Test result tracking
declare -a PASSED_TESTS
declare -a FAILED_TESTS

# ==============================================================================
# OUTPUT FUNCTIONS
# ==============================================================================
print_header() {
    echo -e "${C_BOLD}${C_BLUE}═══════════════════════════════════════════════════════════${C_RESET}"
    echo -e "${C_BOLD}${C_BLUE}  $1${C_RESET}"
    echo -e "${C_BOLD}${C_BLUE}═══════════════════════════════════════════════════════════${C_RESET}"
}

print_test() {
    echo -e "${C_CYAN}[TEST]${C_RESET} $1"
}

print_pass() {
    echo -e "${C_GREEN}[PASS]${C_RESET} $1"
    ((PASS_COUNT++)) || true
}

print_fail() {
    echo -e "${C_RED}[FAIL]${C_RESET} $1"
    ((FAIL_COUNT++)) || true
}

print_info() {
    echo -e "${C_BLUE}[INFO]${C_RESET} $1"
}

print_summary() {
    echo ""
    echo -e "${C_BOLD}${C_BLUE}═══════════════════════════════════════════════════════════${C_RESET}"
    echo -e "${C_BOLD}  Test Summary${C_RESET}"
    echo -e "${C_BOLD}${C_BLUE}═══════════════════════════════════════════════════════════${C_RESET}"
    echo -e "  Total Tests:    ${TEST_COUNT}"
    echo -e "  ${C_GREEN}Passed:${C_RESET}          ${PASS_COUNT}"
    echo -e "  ${C_RED}Failed:${C_RESET}          ${FAIL_COUNT}"
    
    if [[ ${FAIL_COUNT} -gt 0 ]]; then
        echo ""
        echo -e "${C_RED}${C_BOLD}Failed Tests:${C_RESET}"
        for test in "${FAILED_TESTS[@]}"; do
            echo -e "  ${C_RED}✗${C_RESET} $test"
        done
    fi
    echo -e "${C_BOLD}${C_BLUE}═══════════════════════════════════════════════════════════${C_RESET}"
}

show_help() {
    head -n 11 "$0" | tail -n 10
}

# ==============================================================================
# TEST EXECUTION
# ==============================================================================
run_bash_test() {
    local test_file="$1"
    local test_name="$(basename "${test_file}" .sh)"
    
    ((TEST_COUNT++)) || true
    print_test "$test_name"
    
    if bash "${test_file}" > /tmp/test_output.log 2>&1; then
        print_pass "$test_name"
        PASSED_TESTS+=("$test_name")
    else
        print_fail "$test_name"
        FAILED_TESTS+=("$test_name")
        if [[ "${VERBOSE}" == "true" ]]; then
            cat /tmp/test_output.log | sed 's/^/    /'
        fi
    fi
}

run_unit_tests() {
    print_header "Running Unit Tests"
    if [[ ! -d "${SCRIPT_DIR}/unit" ]]; then
        print_info "No unit tests directory found"
        return 0
    fi
    
    for test_file in "${SCRIPT_DIR}"/unit/*.sh; do
        [[ -f "$test_file" ]] || continue
        run_bash_test "$test_file"
    done
}

run_integration_tests() {
    print_header "Running Integration Tests"
    if [[ ! -d "${SCRIPT_DIR}/integration" ]]; then
        print_info "No integration tests directory found"
        return 0
    fi
    
    for test_file in "${SCRIPT_DIR}"/integration/*.sh; do
        [[ -f "$test_file" ]] || continue
        run_bash_test "$test_file"
    done
}

# ==============================================================================
# MAIN
# ==============================================================================
main() {
    case "${TEST_TYPE}" in
        --help|-h)
            show_help
            exit 0
            ;;
        --unit)
            run_unit_tests
            ;;
        --integration)
            run_integration_tests
            ;;
        --verbose)
            VERBOSE="true"
            run_unit_tests
            run_integration_tests
            ;;
        all)
            run_unit_tests
            run_integration_tests
            ;;
        *)
            echo "Unknown option: ${TEST_TYPE}"
            show_help
            exit 1
            ;;
    esac
    
    print_summary
    
    # Exit with error code if any tests failed
    [[ ${FAIL_COUNT} -eq 0 ]] && exit 0 || exit 1
}

main "$@"
