#!/usr/bin/env bash
# =============================================================================
# Pull completed days of honeypot logs (Cowrie SSH + decoy website) into LogHound.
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
# Git Bash on Windows rewrites /tmp/... arguments into Windows paths; the
# container paths below must reach docker untouched
export MSYS_NO_PATHCONV=1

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

COWRIE_DIR="$(remote "sudo docker volume inspect cowrie-var -f '{{.Mountpoint}}'")/log/cowrie"
WEB_DIR=/var/log/honeyweb
TODAY="$(remote "date -u +%F")"       # server's UTC date: today's files are still being written
mkdir -p "$DIR"

# pull <remote dir> <file> <loghound type>: download once, load once
pull() {
    local dir="$1" f="$2" type="$3"
    if [ ! -s "$DIR/$f" ]; then
        echo "downloading $f"
        remote "sudo cat $dir/$f" > "$DIR/$f.part" && mv "$DIR/$f.part" "$DIR/$f"
    fi
    # drop your own visits/tests (HONEYPOT_IGNORE_IPS in .env, space-separated):
    # matches a web log line's leading IP or Cowrie's "src_ip" field
    local src="$DIR/$f"
    if [ -n "$IGNORE_RE" ]; then
        src="$DIR/.filtered"
        grep -vE "$IGNORE_RE" "$DIR/$f" > "$src" || true
    fi
    docker compose cp "$src" "api:/tmp/$f" >/dev/null
    docker compose exec -T api python -m scripts.load_file "/tmp/$f" --type "$type" --skip-loaded
}

if [ -z "${HONEYPOT_IGNORE_IPS:-}" ] && [ -f .env ]; then
    HONEYPOT_IGNORE_IPS="$(grep -E '^HONEYPOT_IGNORE_IPS=' .env | cut -d= -f2- || true)"
fi
IGNORE_RE=""
for ip in ${HONEYPOT_IGNORE_IPS:-}; do
    q="${ip//./\\.}"
    IGNORE_RE="${IGNORE_RE:+$IGNORE_RE|}^$q |\"src_ip\": ?\"$q\""
done

# SSH honeypot: Cowrie rotates cowrie.json at midnight UTC -> cowrie.json.<date>
ssh_files=$(remote "sudo ls $COWRIE_DIR" | grep -E '^cowrie\.json\..+' || true)
# decoy website: nginx writes access-YYYY-MM-DD.log; skip today's (still growing)
web_files=$(remote "ls $WEB_DIR 2>/dev/null" | grep -E '^access-[0-9]{4}-[0-9]{2}-[0-9]{2}\.log$' \
            | grep -v "access-$TODAY.log" || true)

# What Cowrie captured (downloads, uploads, files bots wrote): sha256, size and
# `file -b` type - METADATA only, the samples stay on the honeypot. Loaded
# first, because the malware rule grades severity by file type.
SAMPLES_DIR="${COWRIE_DIR%/log/cowrie}/lib/cowrie/downloads"
remote "sudo sh -c 'cd $SAMPLES_DIR && for f in *; do
            case \$f in *[!0-9a-f]*) continue;; esac
            [ \${#f} -eq 64 ] || continue
            printf \"%s\t%s\t%s\n\" \"\$f\" \"\$(stat -c %s \"\$f\")\" \"\$(file -b \"\$f\")\"
        done'" > "$DIR/samples.tsv"
docker compose cp "$DIR/samples.tsv" api:/tmp/samples.tsv >/dev/null
docker compose exec -T api python -m scripts.load_samples /tmp/samples.tsv

for f in $ssh_files; do pull "$COWRIE_DIR" "$f" honeypot; done
for f in $web_files; do pull "$WEB_DIR" "$f" web; done

# Logs are now loaded (each file in its own transaction - an interrupted load
# rolls back and reruns next time). Enrichment is slow and picks up where it
# left off, so a stop here is harmless: never let it fail the whole sync.
# where the attacks come from: country/ISP for the busiest new IPs (skipped
# without ABUSEIPDB_API_KEY; stays inside the daily budget)
docker compose exec -T api python -m scripts.intel_enrich --limit "${INTEL_PER_SYNC:-300}" \
    || echo "intel_enrich interrupted - resumes next sync"

# name the captured malware (hashes only; skipped without VIRUSTOTAL_API_KEY).
# The free API allows 4 lookups/minute, so each sync checks a few more.
docker compose exec -T api python -m scripts.vt_enrich --limit "${VT_PER_SYNC:-12}" \
    || echo "vt_enrich interrupted - resumes next sync"

if [ -z "$ssh_files$web_files" ]; then
    echo "No completed days yet (new files start at midnight UTC). Today so far:"
    remote "sudo grep -c '\"cowrie.login' $COWRIE_DIR/cowrie.json || true" | sed 's/^/  SSH login attempts: /'
    remote "wc -l < $WEB_DIR/access-$TODAY.log 2>/dev/null || echo 0" | sed 's/^/  web requests:       /'
fi
