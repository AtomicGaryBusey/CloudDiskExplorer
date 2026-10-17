#!/bin/bash
# Wait for a task started by launch-task.py on one Azure VM: poll every minute until FOLDER\NAME.done exists, then
# print its exit code and the end of the log, and exit. Start one per VM (in the background), so each VM's next
# step can begin as soon as that VM is done instead of when the slowest one is.
#   tests/azure/wait-task.sh RESOURCE_GROUP VM 'W:\fixtures' seed-dedup [MINUTES]
# It gives up after MINUTES (default 40; set about twice the expected time) and prints TIMEOUT with the last
# progress lines, so a hung job is noticed. Anything ending in .progress in FOLDER is shown as it goes.
set -u
rg=$1 vm=$2 folder=$3 name=$4 minutes=${5:-40}
poll=$(mktemp); out=$(mktemp); trap 'rm -f "$poll" "$out"' EXIT
cat > "$poll" <<EOF
Get-Content '$folder\\*.progress' -ErrorAction SilentlyContinue | Select-Object -Last 3
if (Test-Path '$folder\\$name.done') {
    "DONE " + (Get-Content '$folder\\$name.done')
    Get-Content '$folder\\$name.error' -ErrorAction SilentlyContinue
    Get-Content '$folder\\$name*.log' -Tail 10
}
EOF
start=$(date +%s)
while :; do
    az vm run-command invoke -g "$rg" -n "$vm" --command-id RunPowerShellScript --scripts @"$poll" \
        --query "value[0].message" -o tsv > "$out" 2>&1
    if grep -q "^DONE" "$out"; then echo "$vm $(date -u +%H:%MZ) done"; cat "$out"; exit 0; fi
    if [ $(( $(date +%s) - start )) -gt $(( minutes * 60 )) ]; then
        echo "$vm $(date -u +%H:%MZ) TIMEOUT after $minutes minutes"; cat "$out"; exit 1
    fi
    sleep 60
done
