#!/usr/bin/env bash
# Quick test script

set -euo pipefail

if [ -z "${GITHUB_TOKEN:-}" ]; then
    echo "Error: GITHUB_TOKEN not set"
    exit 1
fi

echo "Running bug hunter in dry-run mode..."
DRY_RUN=true LOG_LEVEL=DEBUG python -m bug_hunter.main