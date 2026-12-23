#!/usr/bin/env bash
# =============================================================================
# Unattended honeypot sync (for Windows Task Scheduler): makes sure Docker
# Desktop and LogHound are running, then runs tools/sync_honeypot.sh.
#
#   bash tools/scheduled_sync.sh >> data/honeypot/sync.log 2>&1
#
# Registered as a daily Windows task "LogHound Honeypot Sync" (wakes the PC,
# runs whether or not the sync finishes - each step is resumable). To recreate:
#   $b = "C:\Program Files\Git\bin\bash.exe"
#   Register-ScheduledTask -TaskName "LogHound Honeypot Sync" -Force `
#     -Action    (New-ScheduledTaskAction -Execute $b -Argument '-lc "cd /c/Claude/LogHound && bash tools/scheduled_sync.sh >> data/honeypot/sync.log 2>&1"') `
#     -Trigger   (New-ScheduledTaskTrigger -Daily -At 7:30PM) `
#     -Settings  (New-ScheduledTaskSettingsSet -WakeToRun -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)) `
#     -Principal (New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive)
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
echo "===== $(date) ====="

if ! docker info >/dev/null 2>&1; then
    echo "Docker isn't running - starting Docker Desktop"
    docker desktop start --timeout 300 || echo "docker desktop start returned an error; waiting anyway"
    for _ in $(seq 1 60); do
        docker info >/dev/null 2>&1 && break
        sleep 5
    done
fi
if ! docker info >/dev/null 2>&1; then
    echo "Docker did not come up - giving up (run tools/sync_honeypot.sh by hand later)"
    exit 1
fi

echo "Starting LogHound"
docker compose up -d --wait || { echo "LogHound failed to start"; exit 1; }

bash tools/sync_honeypot.sh
echo "done"
