#!/bin/sh
# The signer and the validator are separate Go modules, so a package both need
# cannot be imported from one place. Such a package is kept as two identical
# copies, one per module; this script fails when a pair has drifted apart.
#
# Fix a failure by making the change in one copy and copying the directory
# over the other.
set -eu

cd "$(dirname "$0")/.."

status=0

# identical <package directory relative to a module root>
identical() {
    if ! diff -r "signer/$1" "validator/$1"; then
        echo "error: signer/$1 and validator/$1 must be identical copies" >&2
        status=1
    fi
}

identical internal/mldsa44

exit "$status"
