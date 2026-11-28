#!/usr/bin/env bash
# Shared docs-only path predicate for CI path filters.
#
# A pull request is docs-only when it changes at least one file and every
# changed path matches DOCS_ONLY_RE. Pushes, tags, and workflow_dispatch are
# never treated as docs-only, so main and release runs still execute the full
# suites.
#
# Sourced by hack/e2e-plan.sh. Executed by workflows, in which case it writes
# docs_only and run_heavy to GITHUB_OUTPUT (or stdout when that is unset).
set -euo pipefail

# Every changed path must match this for a PR to be treated as docs-only.
# Keep in sync with the cases covered by hack/docs-only_test.sh.
DOCS_ONLY_RE='^(docs/|.*\.md$|mkdocs\.yml$|LICENSE$|\.github/ISSUE_TEMPLATE/)'

# docs_only_file_list <multiline-file-list>
# Returns 0 when the list is non-empty and every path is docs-only.
docs_only_file_list() {
    local files="$1"
    local file_count
    file_count="$(printf '%s\n' "$files" | sed '/^$/d' | wc -l)"
    [ "$file_count" -gt 0 ] && ! grep -qvE "$DOCS_ONLY_RE" <<<"$files"
}

docs_only_fetch_pr_files() {
    if [ -n "${CHANGED_FILES_OVERRIDE+x}" ]; then
        printf '%s' "$CHANGED_FILES_OVERRIDE"
        return
    fi
    : "${PR_NUMBER:?PR_NUMBER is required for pull_request events}"
    : "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required for pull_request events}"
    gh api "repos/${GITHUB_REPOSITORY}/pulls/${PR_NUMBER}/files" --paginate --jq '.[].filename'
}

docs_only_evaluate() {
    local event="${EVENT_NAME:-}"
    docs_only=false
    run_heavy=true
    if [ "$event" = "pull_request" ]; then
        local files
        files="$(docs_only_fetch_pr_files)"
        if docs_only_file_list "$files"; then
            docs_only=true
            run_heavy=false
        fi
    fi
}

if [ "${BASH_SOURCE[0]}" -ef "$0" ]; then
    docs_only_evaluate
    echo "docs_only=${docs_only} run_heavy=${run_heavy} (event ${EVENT_NAME:-})"
    {
        echo "docs_only=${docs_only}"
        echo "run_heavy=${run_heavy}"
    } >> "${GITHUB_OUTPUT:-/dev/stdout}"
fi
