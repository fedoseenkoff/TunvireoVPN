#!/usr/bin/env bash
set -euo pipefail
if [[ "${RUNNER_OS:-}" == Windows ]]; then
    python scripts/check_release_metadata.py
else
    python3 scripts/check_release_metadata.py
fi
version="$(tr -d '[:space:]' < VERSION)"
[[ "${GITHUB_REF_TYPE:-}" == tag && "${GITHUB_REF_NAME:-}" == "v$version" ]] || {
    echo "Expected release tag v$version matching VERSION" >&2
    exit 1
}
