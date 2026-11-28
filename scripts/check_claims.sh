#!/usr/bin/env bash
# check_claims.sh — verify that every test-backed claim in docs/claims-audit.md
# names a test function that actually exists in src/test.rs.
#
# Exits 1 if any test-backed row names a function not found in src/test.rs.
# Exits 1 if any row is missing a status field.
# Exits 0 if all checks pass.
#
# No external tools beyond bash and grep are required.

set -euo pipefail

AUDIT="docs/claims-audit.md"
TESTS="src/test.rs"
ERRORS=0

if [ ! -f "$AUDIT" ]; then
    echo "ERROR: $AUDIT not found" >&2
    exit 1
fi

if [ ! -f "$TESTS" ]; then
    echo "ERROR: $TESTS not found" >&2
    exit 1
fi

# --- Check 1: every row in Part 1 table must have a status field ---
# A table row starts with | followed by a digit (the # column).
# Count rows that do NOT contain one of the three valid statuses.
missing_status=0
while IFS= read -r line; do
    if echo "$line" | grep -qE '^\| [0-9]'; then
        if ! echo "$line" | grep -qE 'test-backed|code-only|not verified'; then
            echo "ERROR: row missing status: $line" >&2
            missing_status=$((missing_status + 1))
        fi
    fi
done < "$AUDIT"

if [ "$missing_status" -gt 0 ]; then
    echo "FAIL: $missing_status row(s) missing a status field." >&2
    ERRORS=$((ERRORS + 1))
fi

# --- Check 2: every test function named in a test-backed row must exist ---
# Extract test function names from test-backed rows.
# A test-backed row contains the literal string "test-backed" and backtick-quoted
# function names like `fn_name` or plain names separated by commas/spaces.
#
# Strategy: extract every word that looks like a test function name
# (starts with check_auth_, test_, or behaviour_) from test-backed rows.

missing_tests=0
while IFS= read -r line; do
    if echo "$line" | grep -q 'test-backed'; then
        # Extract all tokens that look like test function names
        # (alphanumeric + underscore, starts with check_auth_, test_, or behaviour_)
        # They appear in the Test column (5th pipe-delimited field).
        for token in $(echo "$line" | grep -oE '(check_auth_|test_|behaviour_)[a-zA-Z0-9_]+'); do
            if ! grep -q "fn ${token}\b" "$TESTS"; then
                echo "ERROR: test-backed claim names '${token}' but no 'fn ${token}' found in $TESTS" >&2
                missing_tests=$((missing_tests + 1))
            fi
        done
    fi
done < "$AUDIT"

if [ "$missing_tests" -gt 0 ]; then
    echo "FAIL: $missing_tests test name(s) in claims-audit.md not found in $TESTS." >&2
    ERRORS=$((ERRORS + 1))
fi

# --- Summary ---
if [ "$ERRORS" -eq 0 ]; then
    echo "claims check: all test-backed claims verified against $TESTS"
    exit 0
else
    echo "claims check: FAILED with $ERRORS error group(s)" >&2
    exit 1
fi
