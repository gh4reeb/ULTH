#!/usr/bin/env bash
# ==============================================================================
# Integration Tests - Test script execution and output
# ==============================================================================

set -Eeuo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${TESTS_DIR}/helpers.sh"

PROJECT_ROOT="$(dirname "${TESTS_DIR}")"
SCRIPT_PATH="${PROJECT_ROOT}/latest.sh"

# ==============================================================================
# SETUP
# ==============================================================================

test_section "Integration Test Setup"

# Verify the script is readable
assert_success "Script is readable" test -r "$SCRIPT_PATH"

# ==============================================================================
# TEST: Script validation
# ==============================================================================

test_section "Script Validation"

# Check if script provides usage information
assert_file_contains "$SCRIPT_PATH" "Description:" "Has description"
assert_file_contains "$SCRIPT_PATH" "Version:" "Has version"
assert_file_contains "$SCRIPT_PATH" "Author:" "Has author information"

# ==============================================================================
# TEST: Global constants
# ==============================================================================

test_section "Global Constants and Configuration"

# Check for required global variables
assert_file_contains "$SCRIPT_PATH" "SCRIPT_NAME=" "Defines SCRIPT_NAME"
assert_file_contains "$SCRIPT_PATH" "SCRIPT_PID=" "Defines SCRIPT_PID"
assert_file_contains "$SCRIPT_PATH" "readonly SCAN_TMPDIR=" "Defines SCAN_TMPDIR"
assert_file_contains "$SCRIPT_PATH" "readonly REPORT_DIR=" "Defines REPORT_DIR"

# ==============================================================================
# TEST: Report file definitions
# ==============================================================================

test_section "Report Output Files"

# Check for required report files
assert_file_contains "$SCRIPT_PATH" "JSON_REPORT=" "Defines JSON_REPORT"
assert_file_contains "$SCRIPT_PATH" "HTML_REPORT=" "Defines HTML_REPORT"
assert_file_contains "$SCRIPT_PATH" "TEXT_REPORT=" "Defines TEXT_REPORT"
assert_file_contains "$SCRIPT_PATH" "LOG_FILE=" "Defines LOG_FILE"

# ==============================================================================
# TEST: Database files
# ==============================================================================

test_section "Finding Databases"

# Check for database definitions
assert_file_contains "$SCRIPT_PATH" "FINDINGS_DB=" "Defines FINDINGS_DB"
assert_file_contains "$SCRIPT_PATH" "ENVIRONMENT_DB=" "Defines ENVIRONMENT_DB"
assert_file_contains "$SCRIPT_PATH" "PROCESSES_DB=" "Defines PROCESSES_DB"
assert_file_contains "$SCRIPT_PATH" "NETWORK_DB=" "Defines NETWORK_DB"
assert_file_contains "$SCRIPT_PATH" "KERNEL_DB=" "Defines KERNEL_DB"
assert_file_contains "$SCRIPT_PATH" "PERSISTENCE_DB=" "Defines PERSISTENCE_DB"

# ==============================================================================
# RESULTS
# ==============================================================================

print_test_results "Integration Tests"

