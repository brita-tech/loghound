#!/usr/bin/env bash
# =============================================================================
# Pull completed days of Cowrie honeypot logs and load them into LogHound.
#
#   bash tools/sync_honeypot.sh            (server IP from HONEYPOT_HOST in .env)
#
# Safe to run as often as you like: each day's file is downloaded once and
# loaded once (load_file --skip-loaded). Only ROTATED files are synced - today's
# cowrie.json is still being written, so it arrives after midnight (UTC).
# Only text logs are copied; downloaded malware samples stay on the server.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

# the server IP comes from HONEYPOT_HOST, or from .env
if [ -z "${HONEYPOT_HOST:-}" ] && [ -f .env ]; then
    HONEYPOT_HOST="$(grep -E '^HONEYPOT_HOST=' .env | cut -d= -f2- || true)"
fi
HOST="${HONEYPOT_HOST:?set HONEYPOT_HOST (in .env or the environment) to the honeypot server IP}"
SSH_USER="${HONEYPOT_USER:-azureuser}"
PORT="${HONEYPOT_PORT:-22222}"
KEY="${HONEYPOT_KEY:-$HOME/.ssh/loghound_honeypot}"
DIR="data/honeypot"            # gitignored

remote() { ssh -i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 \
               "$SSH_USER@$HOST" "$@"; }

LOGDIR="$(remote "sudo docker volume inspect cowrie-var -f '{{.Mountpoint}}'")/log/cowrie"
mkdir -p "$DIR"

files=$(remote "sudo ls $LOGDIR" | grep -E '^cowrie\.json\..+' || true)
if [ -z "$files" ]; then
    echo "No completed days yet (logs rotate at midnight UTC). Today so far:"
    remote "sudo grep -c '\"cowrie.login' $LOGDIR/cowrie.json || true" | sed 's/^/  login attempts: /'
    exit 0
fi

for f in $files; do
    if [ ! -s "$DIR/$f" ]; then
        echo "downloading $f"
        remote "sudo cat $LOGDIR/$f" > "$DIR/$f.part" && mv "$DIR/$f.part" "$DIR/$f"
    fi
    MSYS_NO_PATHCONV=1 docker compose cp "$DIR/$f" "api:/tmp/$f" >/dev/null
    docker compose exec -T api python -m scripts.load_file "/tmp/$f" --type honeypot --skip-loaded
done
