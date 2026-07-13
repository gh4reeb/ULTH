#!/usr/bin/env bash
# ==============================================================================
# Test Helper Functions - shared utilities for all tests
# ==============================================================================

# Colors for test output
readonly TEST_C_RED='\033[0;31m'
readonly TEST_C_GREEN='\033[0;32m'
readonly TEST_C_YELLOW='\033[0;33m'
readonly TEST_C_RESET='\033[0m'
readonly TEST_C_BOLD='\033[1m'

# Assertion counter
ASSERTIONS=0
ASSERTION_FAILURES=0

# ==============================================================================
# ASSERTION FUNCTIONS
# ==============================================================================

# Basic assertion that a command succeeds
assert_success() {
    local description="$1"
    shift
    ((ASSERTIONS++)) || true
    
    if "$@" > /dev/null 2>&1; then
        echo -e "${TEST_C_GREEN}✓${TEST_C_RESET} $description"
        return 0
    else
        echo -e "${TEST_C_RED}✗${TEST_C_RESET} $description"
        ((ASSERTION_FAILURES++)) || true
        return 1
    fi
}

# Basic assertion that a command fails
assert_failure() {
    local description="$1"
    shift
    ((ASSERTIONS++)) || true
    
    if ! "$@" > /dev/null 2>&1; then
        echo -e "${TEST_C_GREEN}✓${TEST_C_RESET} $description"
        return 0
    else
        echo -e "${TEST_C_RED}✗${TEST_C_RESET} $description"
        ((ASSERTION_FAILURES++)) || true
        return 1
    fi
}

# Assertion for equality
assert_equal() {
    local expected="$1"
    local actual="$2"
    local description="${3:-equality check}"
    ((ASSERTIONS++)) || true
    
    if [[ "$expected" == "$actual" ]]; then
        echo -e "${TEST_C_GREEN}✓${TEST_C_RESET} $description"
        return 0
    else
        echo -e "${TEST_C_RED}✗${TEST_C_RESET} $description"
        echo -e "  ${TEST_C_RED}Expected:${TEST_C_RESET} $expected"
        echo -e "  ${TEST_C_RED}Actual:${TEST_C_RESET}   $actual"
        ((ASSERTION_FAILURES++)) || true
        return 1
    fi
}

# Assertion for inequality
assert_not_equal() {
    local unexpected="$1"
    local actual="$2"
    local description="${3:-inequality check}"
    ((ASSERTIONS++)) || true
    
    if [[ "$unexpected" != "$actual" ]]; then
        echo -e "${TEST_C_GREEN}✓${TEST_C_RESET} $description"
        return 0
    else
        echo -e "${TEST_C_RED}✗${TEST_C_RESET} $description"
        echo -e "  ${TEST_C_RED}Should not be:${TEST_C_RESET} $actual"
        ((ASSERTION_FAILURES++)) || true
        return 1
    fi
}

# Assertion for file existence
assert_file_exists() {
    local filepath="$1"
    local description="${2:-file exists: $filepath}"
    ((ASSERTIONS++)) || true
    
    if [[ -f "$filepath" ]]; then
        echo -e "${TEST_C_GREEN}✓${TEST_C_RESET} $description"
        return 0
    else
        echo -e "${TEST_C_RED}✗${TEST_C_RESET} $description"
        ((ASSERTION_FAILURES++)) || true
        return 1
    fi
}

# Assertion for directory existence
assert_dir_exists() {
    local dirpath="$1"
    local description="${2:-directory exists: $dirpath}"
    ((ASSERTIONS++)) || true
    
    if [[ -d "$dirpath" ]]; then
        echo -e "${TEST_C_GREEN}✓${TEST_C_RESET} $description"
        return 0
    else
        echo -e "${TEST_C_RED}✗${TEST_C_RESET} $description"
        ((ASSERTION_FAILURES++)) || true
        return 1
    fi
}

# Assertion for file containing string
assert_file_contains() {
    local filepath="$1"
    local pattern="$2"
    local description="${3:-file contains pattern}"
    ((ASSERTIONS++)) || true
    
    if grep -q "$pattern" "$filepath" 2>/dev/null; then
        echo -e "${TEST_C_GREEN}✓${TEST_C_RESET} $description"
        return 0
    else
        echo -e "${TEST_C_RED}✗${TEST_C_RESET} $description"
        echo -e "  ${TEST_C_RED}Pattern not found:${TEST_C_RESET} $pattern"
        echo -e "  ${TEST_C_RED}In file:${TEST_C_RESET} $filepath"
        ((ASSERTION_FAILURES++)) || true
        return 1
    fi
}

# ==============================================================================
# TEST SETUP/TEARDOWN
# ==============================================================================

# Create a temporary test directory
setup_test_dir() {
    local test_dir
    test_dir="$(mktemp -d -t "ulth-test-XXXXXX")" || {
        echo "Failed to create test directory"
        exit 1
    }
    echo "$test_dir"
}

# Clean up test directory
teardown_test_dir() {
    local test_dir="$1"
    [[ -d "$test_dir" ]] && rm -rf "$test_dir"
}

# Print test section header
test_section() {
    local title="$1"
    echo ""
    echo -e "${TEST_C_BOLD}${title}${TEST_C_RESET}"
    echo "─────────────────────────────────────────"
}

# Print test results
print_test_results() {
    local test_name="$1"
    echo ""
    echo -e "${TEST_C_BOLD}Test Results for ${test_name}${TEST_C_RESET}"
    echo "────────────────────────────────────────"
    echo "Assertions: $ASSERTIONS"
    
    if [[ $ASSERTION_FAILURES -eq 0 ]]; then
        echo -e "${TEST_C_GREEN}Status: PASSED${TEST_C_RESET}"
        return 0
    else
        echo -e "${TEST_C_RED}Failures: $ASSERTION_FAILURES${TEST_C_RESET}"
        echo -e "${TEST_C_RED}Status: FAILED${TEST_C_RESET}"
        return 1
    fi
}

# ==============================================================================
# MOCK/STUB FUNCTIONS
# ==============================================================================

# Mock a command by creating a wrapper script
mock_command() {
    local cmd_name="$1"
    local mock_dir="$2"
    local mock_output="${3:-}"
    
    local mock_script="${mock_dir}/${cmd_name}"
    
    cat > "$mock_script" << 'EOF'
#!/usr/bin/env bash
# Mocked command - output configured by test
echo "$MOCK_OUTPUT"
EOF
    
    chmod +x "$mock_script"
}

export TEST_C_RED TEST_C_GREEN TEST_C_YELLOW TEST_C_RESET TEST_C_BOLD
