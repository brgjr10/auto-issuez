#!/usr/bin/env bash
# shellcheck shell=bash
set -euo pipefail

CONFIG_FILE="/app/bug_hunter_config.json"
STATE_FILE="/data/.bug_hunt_state.json"
SCAN_INTERVAL=1800

RUNNING=true

cleanup() {
    echo "Received signal, shutting down gracefully..."
    RUNNING=false
}

trap cleanup SIGTERM SIGINT SIGHUP

echo "Starting Bug Hunter container"
echo "Config: $CONFIG_FILE"
echo "State: $STATE_FILE"
echo "Scan interval: ${SCAN_INTERVAL}s"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Config file not found: $CONFIG_FILE" >&2
    exit 1
fi

if [[ ! -f "$STATE_FILE" ]]; then
    echo "WARNING: State file not found: $STATE_FILE (will be created)"
fi

run_scan() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Running bug hunter scan..."
    python -m bug_hunter \
        --config "$CONFIG_FILE" \
        --state "$STATE_FILE" \
        --fix \
        --create-pr
    local exit_code=$?
    if [[ $exit_code -eq 0 ]]; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] Scan completed successfully"
    else
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] Scan failed with exit code $exit_code" >&2
    fi
    return $exit_code
}

run_scan

while [ "$RUNNING" = true ]; do
    sleep "$SCAN_INTERVAL" &
    wait "$!"
    if [ "$RUNNING" = true ]; then
        run_scan
    fi
done

echo "Bug Hunter container stopped"
