#!/usr/bin/env bash
# ==============================================================================
# Unit Tests - Test basic script functionality
# ==============================================================================

set -Eeuo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${TESTS_DIR}/helpers.sh"

PROJECT_ROOT="$(dirname "${TESTS_DIR}")"
SCRIPT_PATH="${PROJECT_ROOT}/latest.sh"

# ==============================================================================
# SETUP
# ==============================================================================

test_section "Setup"

# Verify script exists
assert_file_exists "$SCRIPT_PATH" "Main script exists"

# ==============================================================================
# TEST: Script header and basic structure
# ==============================================================================

test_section "Script Structure Tests"

# Check script has proper shebang
assert_file_contains "$SCRIPT_PATH" "#!/usr/bin/env bash" "Has correct shebang"

# Check script has error handling
assert_file_contains "$SCRIPT_PATH" "set -Eeuo pipefail" "Has error handling"

# Check script has MIT license
assert_file_contains "$SCRIPT_PATH" "MIT" "References MIT license"

# ==============================================================================
# TEST: Key functions exist
# ==============================================================================

test_section "Function Definitions"

# These functions should be defined in the script
assert_file_contains "$SCRIPT_PATH" "log_info()" "Has log_info function"
assert_file_contains "$SCRIPT_PATH" "print_msg()" "Has print_msg function"
assert_file_contains "$SCRIPT_PATH" "add_finding()" "Has add_finding function"
assert_file_contains "$SCRIPT_PATH" "section_header()" "Has section_header function"

# ==============================================================================
# RESULTS
# ==============================================================================

print_test_results "Unit Tests"
