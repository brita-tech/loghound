#!/usr/bin/env bash
# =============================================================================
# LogHound honeypot server setup (Ubuntu 24.04). Run as root (sudo).
#
#   phase 1:  sudo bash setup.sh prepare   - updates, firewall, real SSH ALSO on $ADMIN_PORT
#   (verify you can log in on $ADMIN_PORT from your own machine!)
#   phase 2:  sudo bash setup.sh honeypot  - real SSH ONLY on $ADMIN_PORT, Cowrie takes port 22
#   optional: sudo bash setup.sh web       - static decoy website on port 80 (copy honeypot/web to /tmp/honeyweb first)
#
# Two phases so a mistake (e.g. a cloud firewall that blocks $ADMIN_PORT) can't
# lock you out: port 22 keeps working until you've proven $ADMIN_PORT works.
# =============================================================================
set -euo pipefail

ADMIN_PORT="${ADMIN_PORT:-22222}"
COWRIE_IMAGE="${COWRIE_IMAGE:-cowrie/cowrie:latest}"

log() { printf '\n==> %s\n' "$*"; }

prepare() {
    log "Updating packages and enabling automatic security updates"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get upgrade -y
    apt-get install -y unattended-upgrades ufw docker.io
    dpkg-reconfigure -f noninteractive unattended-upgrades

    # small VMs (~1 GB RAM): a 1 GB swap file keeps Docker + Cowrie from being OOM-killed
    if ! swapon --show | grep -q . ; then
        log "Adding a 1 GB swap file"
        fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
        grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    fi

    log "Hardening the REAL ssh server (keys only, no root login) and adding port $ADMIN_PORT"
    cat > /etc/ssh/sshd_config.d/10-loghound.conf <<EOF
# LogHound honeypot: real admin SSH. Port 22 stays until phase 2.
Port 22
Port $ADMIN_PORT
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
MaxAuthTries 3
EOF
    sshd -t   # refuse to continue if the config is invalid
    # Ubuntu 24.04 starts sshd through ssh.socket; the generator reads the Port lines
    systemctl daemon-reload
    systemctl restart ssh.socket 2>/dev/null || true
    systemctl restart ssh

    log "Host firewall: allow 22 (honeypot soon) and $ADMIN_PORT (admin) only"
    ufw default deny incoming
    ufw default allow outgoing
    ufw allow 22/tcp
    ufw allow "$ADMIN_PORT"/tcp
    ufw --force enable

    log "Phase 1 done. From YOUR machine, check:  ssh -p $ADMIN_PORT <user>@<this-ip>"
}

honeypot() {
    log "Moving the real ssh server to port $ADMIN_PORT ONLY"
    sed -i '/^Port 22$/d' /etc/ssh/sshd_config.d/10-loghound.conf
    sshd -t
    systemctl daemon-reload
    systemctl restart ssh.socket 2>/dev/null || true
    systemctl restart ssh
    sleep 2
    if ss -ltn | grep -qE ':22\s'; then
        echo "Something is still listening on port 22 - not starting Cowrie" >&2
        exit 1
    fi

    log "Starting Cowrie (fake SSH server) on port 22"
    docker pull "$COWRIE_IMAGE"
    docker rm -f cowrie 2>/dev/null || true
    # - port 22 on the host -> Cowrie's 2222 inside the container
    # - logs/downloads live in a named volume so they survive container upgrades
    # - capped memory/CPU so a flood of bots can't take the whole VM down
    docker run -d --name cowrie --restart unless-stopped \
        -p 22:2222 \
        --memory 512m --cpus 1 \
        -v cowrie-var:/cowrie/cowrie-git/var \
        "$COWRIE_IMAGE"

    sleep 5
    docker ps --filter name=cowrie --format '{{.Names}}: {{.Status}}'
    log "Honeypot is live. Logs: $(docker volume inspect cowrie-var -f '{{.Mountpoint}}')/log/cowrie/"
}

web() {
    # needs honeypot/web/{index.html,nginx.conf} copied to /tmp/honeyweb first
    local src=/tmp/honeyweb site=/opt/honeyweb
    log "Installing the decoy website (static nginx) on port 80"
    install -d -m 755 "$site/html" "$site/conf"
    install -m 644 "$src/index.html" "$site/html/index.html"
    install -m 644 "$src/nginx.conf" "$site/conf/default.conf"
    # nginx workers run as uid 101 inside the official image; let them write logs
    install -d -m 755 -o 101 -g 101 /var/log/honeyweb

    ufw allow 80/tcp
    docker rm -f honeyweb 2>/dev/null || true
    docker run -d --name honeyweb --restart unless-stopped \
        -p 80:80 \
        --memory 128m --cpus 0.5 \
        --read-only --tmpfs /var/cache/nginx --tmpfs /var/run \
        -v "$site/html:/usr/share/nginx/html:ro" \
        -v "$site/conf/default.conf:/etc/nginx/conf.d/default.conf:ro" \
        -v /var/log/honeyweb:/var/log/honeyweb \
        nginx:alpine
    sleep 3
    docker ps --filter name=honeyweb --format '{{.Names}}: {{.Status}}'
    log "Decoy website is live. Logs: /var/log/honeyweb/access-YYYY-MM-DD.log"
}

case "${1:-}" in
    prepare)  prepare ;;
    honeypot) honeypot ;;
    web)      web ;;
    *) echo "usage: sudo bash $0 prepare|honeypot|web" >&2; exit 2 ;;
esac
