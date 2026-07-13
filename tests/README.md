# ULTH Test Infrastructure

## Overview

This directory contains the test suite for ULTH (Universal Linux Threat Hunter). The test infrastructure includes:

- **Unit Tests**: Verify individual functions and script structure
- **Integration Tests**: Test script execution and interaction
- **Test Helpers**: Shared utilities and assertion functions
- **Fixtures**: Sample data and mock objects for testing

## Directory Structure

```
tests/
├── run_tests.sh              # Main test runner
├── helpers.sh                # Shared helper functions and assertions
├── unit/                     # Unit tests
│   └── test_script_structure.sh
├── integration/              # Integration tests
│   └── test_script_execution.sh
└── fixtures/                 # Test fixtures and sample data
```

## Running Tests

### Run all tests
```bash
./tests/run_tests.sh
```

### Run only unit tests
```bash
./tests/run_tests.sh --unit
```

### Run only integration tests
```bash
./tests/run_tests.sh --integration
```

### Run with verbose output
```bash
./tests/run_tests.sh --verbose
```

### Get help
```bash
./tests/run_tests.sh --help
```

## Test Results

After running tests, you'll see output like:

```
═══════════════════════════════════════════════════════════
  Running Unit Tests
═══════════════════════════════════════════════════════════
[TEST] test_script_structure
  ✓ Has correct shebang
  ✓ Has error handling
  ✓ References MIT license
  ...

═══════════════════════════════════════════════════════════
  Test Summary
═══════════════════════════════════════════════════════════
  Total Tests:    2
  Passed:         2
  Failed:         0
═══════════════════════════════════════════════════════════
```

## Writing Tests

### Basic Test Structure

Create a new test file in `tests/unit/` or `tests/integration/` with this template:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${TESTS_DIR}/helpers.sh"

# Your test code here

print_test_results "Test Name"
```

### Using Assertions

The helpers module provides several assertion functions:

#### Success/Failure Assertions
```bash
assert_success "description" command [args...]
assert_failure "description" command [args...]
```

#### Equality Assertions
```bash
assert_equal "expected" "actual" "description"
assert_not_equal "unexpected" "actual" "description"
```

#### File Assertions
```bash
assert_file_exists "/path/to/file" "description"
assert_dir_exists "/path/to/dir" "description"
assert_file_contains "/path/to/file" "pattern" "description"
```

### Example Test

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${TESTS_DIR}/helpers.sh"

test_section "My Test Section"

assert_equal "foo" "foo" "Equality test"
assert_file_exists "/etc/passwd" "System file exists"
assert_success "pwd works" pwd

print_test_results "My Tests"
```

## Test Fixtures

Place test data files in `tests/fixtures/`. These can be used to mock data or test file parsing.

Example usage:
```bash
fixture_file="${TESTS_DIR}/fixtures/sample_data.txt"
assert_file_exists "$fixture_file" "Fixture exists"
```

## Continuous Integration

These tests can be integrated into CI/CD pipelines:

```bash
# GitHub Actions example
- name: Run Tests
  run: ./tests/run_tests.sh --verbose
```

Exit code will be:
- `0` if all tests pass
- `1` if any tests fail

## Test Coverage Goals

- [ ] Function-level tests for all logging functions
- [ ] Finding management (add_finding)
- [ ] Output format validation (JSON, HTML, TEXT)
- [ ] Database initialization and cleanup
- [ ] Error handling and trap mechanisms
- [ ] Cross-distribution compatibility
- [ ] Performance benchmarks
- [ ] Security scanning accuracy validation

## Adding New Tests

1. Create a new `.sh` file in `tests/unit/` or `tests/integration/`
2. Source the helpers module: `source "${TESTS_DIR}/helpers.sh"`
3. Write your test code using assertion functions
4. Call `print_test_results "Test Name"` at the end
5. Make the file executable (or test runner handles it)
6. Run tests with `./tests/run_tests.sh`

## Troubleshooting

### Tests fail with "helpers.sh not found"
Ensure you're sourcing from the correct path relative to your test file.

### Test output shows only summary, not individual results
Run with `--verbose` flag: `./tests/run_tests.sh --verbose`

### Changes to main script don't affect tests
Tests are designed to be independent. Re-run tests after script changes.

## Best Practices

1. **Isolation**: Each test should be independent and not rely on other tests
2. **Cleanup**: Use `setup_test_dir()` and `teardown_test_dir()` for file operations
3. **Clear Names**: Use descriptive test names that explain what is being tested
4. **One Concern**: Each test should verify one specific behavior
5. **Fixtures**: Use fixtures for test data instead of creating inline
6. **Documentation**: Comment complex test logic

## Contributing

When adding new functionality to ULTH:
1. Add corresponding unit tests
2. Add integration tests if behavior is observable
3. Update fixtures if new data formats are introduced
4. Run full test suite before submitting changes
5. Maintain or improve test coverage

## Resources

- [Bash Best Practices](https://mywiki.wooledge.org/BashGuide)
- [Test-Driven Development](https://en.wikipedia.org/wiki/Test-driven_development)
- [Shell Script Testing Patterns](https://github.com/bats-core/bats-core)

---

**Test Infrastructure Last Updated**: 2024-01-15
**ULTH Version**: 1.0.0
