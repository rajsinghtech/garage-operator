#!/usr/bin/env bash
# Unit tests for hack/docs-only.sh and the e2e-plan docs-only branch.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=hack/docs-only.sh
source "$root/hack/docs-only.sh"

fail=0
assert_docs() {
    local name="$1" want="$2" files="$3"
    if docs_only_file_list "$files"; then
        got=true
    else
        got=false
    fi
    if [ "$got" != "$want" ]; then
        echo "FAIL $name: got docs_only=$got want=$want"
        printf '  files:\n%s\n' "$files" | sed 's/^/    /'
        fail=1
    else
        echo "ok   $name"
    fi
}

assert_docs "readme only" true "README.md"
assert_docs "docs tree" true "docs/operations/upgrades.md"
assert_docs "mkdocs.yml" true "mkdocs.yml"
assert_docs "LICENSE" true "LICENSE"
assert_docs "issue template" true ".github/ISSUE_TEMPLATE/bug.md"
assert_docs "chart readme" true "charts/garage-operator/README.md"
assert_docs "docs stylesheet" true "docs/stylesheets/extra.css"
assert_docs "mixed docs" true $'README.md\nCONTRIBUTING.md\nMIGRATION.md\nmkdocs.yml\ndocs/index.md'
assert_docs "empty list" false ""
assert_docs "docs plus Makefile" false $'docs/index.md\nMakefile'
assert_docs "workflow" false ".github/workflows/test.yml"
assert_docs "go source" false "api/v1beta1/garagecluster_types.go"
assert_docs "this script" false "hack/docs-only.sh"

# Executed-script outputs, using CHANGED_FILES_OVERRIDE so gh is not called.
out="$(mktemp)"
EVENT_NAME=pull_request CHANGED_FILES_OVERRIDE=$'README.md\ndocs/index.md' \
    GITHUB_OUTPUT="$out" "$root/hack/docs-only.sh" >/dev/null
if ! grep -qx 'docs_only=true' "$out" || ! grep -qx 'run_heavy=false' "$out"; then
    echo "FAIL executed docs-only PR"; cat "$out"; fail=1
else
    echo "ok   executed docs-only PR"
fi
EVENT_NAME=pull_request CHANGED_FILES_OVERRIDE=$'README.md\nMakefile' \
    GITHUB_OUTPUT="$out" "$root/hack/docs-only.sh" >/dev/null
if ! grep -qx 'docs_only=false' "$out" || ! grep -qx 'run_heavy=true' "$out"; then
    echo "FAIL executed mixed PR"; cat "$out"; fail=1
else
    echo "ok   executed mixed PR"
fi
EVENT_NAME=push CHANGED_FILES_OVERRIDE='README.md' \
    GITHUB_OUTPUT="$out" "$root/hack/docs-only.sh" >/dev/null
if ! grep -qx 'docs_only=false' "$out" || ! grep -qx 'run_heavy=true' "$out"; then
    echo "FAIL executed push is never docs-only"; cat "$out"; fail=1
else
    echo "ok   executed push is never docs-only"
fi
rm -f "$out"

# e2e-plan still skips the suite for a docs-only PR.
plan_out="$(mktemp)"
EVENT_NAME=pull_request PR_NUMBER=1 GITHUB_REPOSITORY=rajsinghtech/garage-operator \
    LABELS_OVERRIDE="" CHANGED_FILES_OVERRIDE=$'README.md\ndocs/index.md\nmkdocs.yml' \
    GITHUB_OUTPUT="$plan_out" "$root/hack/e2e-plan.sh" >/dev/null
if ! grep -qx 'e2e=false' "$plan_out"; then
    echo "FAIL e2e-plan docs-only should set e2e=false"; cat "$plan_out"; fail=1
else
    echo "ok   e2e-plan docs-only sets e2e=false"
fi
EVENT_NAME=pull_request PR_NUMBER=1 GITHUB_REPOSITORY=rajsinghtech/garage-operator \
    LABELS_OVERRIDE="" CHANGED_FILES_OVERRIDE=$'README.md\nMakefile' \
    GITHUB_OUTPUT="$plan_out" "$root/hack/e2e-plan.sh" >/dev/null
if ! grep -qx 'e2e=true' "$plan_out"; then
    echo "FAIL e2e-plan mixed PR should set e2e=true"; cat "$plan_out"; fail=1
else
    echo "ok   e2e-plan mixed PR sets e2e=true"
fi
rm -f "$plan_out"

if [ "$fail" -ne 0 ]; then
    echo "docs-only tests failed"
    exit 1
fi
echo "all docs-only tests passed"
