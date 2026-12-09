#!/usr/bin/env bash
# =============================================================================
# LogHound honeypot server setup (Ubuntu 24.04). Run as root (sudo).
#
#   phase 1:  sudo bash setup.sh prepare   - updates, firewall, real SSH ALSO on $ADMIN_PORT
#   (verify you can log in on $ADMIN_PORT from your own machine!)
#   phase 2:  sudo bash setup.sh honeypot  - real SSH ONLY on $ADMIN_PORT, Cowrie takes ports 22 + 23
#   re-run:   sudo bash setup.sh cowrie    - restart Cowrie after changing honeypot/cowrie/ (copy it to /tmp/honeycowrie first)
#   optional: sudo bash setup.sh web       - static decoy website + bait pages on port 80 (copy honeypot/web to /tmp/honeyweb first)
#   optional: sudo bash setup.sh https <domain> - free Let's Encrypt certificate + HTTPS on 443 (after web)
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

    cowrie
}

cowrie() {
    # (re)start Cowrie with honeypot/cowrie/ settings - safe to re-run after
    # changing them. Needs honeypot/cowrie copied to /tmp/honeycowrie first.
    local src=/tmp/honeycowrie conf=/opt/cowrie
    log "Installing Cowrie settings (persona, Telnet)"
    install -d -m 755 "$conf"
    install -m 644 "$src/cowrie.env" "$src/build_fs.py" "$conf/"
    rm -rf "$conf/honeyfs" && cp -r "$src/honeyfs" "$conf/honeyfs" && chmod -R a+rX "$conf/honeyfs"

    ufw allow 23/tcp    # Telnet (also needs an inbound rule in the cloud firewall)

    docker pull "$COWRIE_IMAGE"
    log "Building the fake file system (Cowrie's built-in one + honeyfs/)"
    # a throwaway container of the same image, so the base matches this Cowrie version
    docker run --rm --user 0 --entrypoint /cowrie/cowrie-env/bin/python3 \
        -v "$conf:/conf" "$COWRIE_IMAGE" /conf/build_fs.py /conf/honeyfs /conf/fs.pickle
    chmod 644 "$conf/fs.pickle"

    log "Starting Cowrie: fake SSH on port 22, fake Telnet on port 23"
    docker rm -f cowrie 2>/dev/null || true
    # - host 22 -> Cowrie SSH 2222, host 23 -> Cowrie Telnet 2223
    # - logs/downloads live in a named volume so they survive container upgrades
    # - capped memory/CPU so a flood of bots can't take the whole VM down
    docker run -d --name cowrie --restart unless-stopped \
        -p 22:2222 -p 23:2223 \
        --memory 512m --cpus 1 \
        --env-file "$conf/cowrie.env" \
        -v "$conf/fs.pickle:/cowrie/fs.pickle:ro" \
        -v cowrie-var:/cowrie/cowrie-git/var \
        "$COWRIE_IMAGE"

    sleep 5
    docker ps --filter name=cowrie --format '{{.Names}}: {{.Status}}'
    log "Honeypot is live. Logs: $(docker volume inspect cowrie-var -f '{{.Mountpoint}}')/log/cowrie/"
}

web() {
    # needs honeypot/web (site/ + nginx.conf) copied to /tmp/honeyweb first.
    # Safe to re-run after changing the pages.
    local src=/tmp/honeyweb site=/opt/honeyweb
    log "Installing the decoy website (static nginx) on port 80"
    install -d -m 755 "$site/conf" "$site/acme" /etc/letsencrypt
    rm -rf "$site/html" && cp -r "$src/site" "$site/html" && chmod -R a+rX,go-w "$site/html"
    # conf.d = nginx.conf + the shared site; https.conf (if setup.sh https ran) is kept
    install -m 644 "$src/nginx.conf" "$site/conf/default.conf"
    install -m 644 "$src/site.inc" "$src/https.conf.template" "$site/conf/"
    # nginx workers run as uid 101 inside the official image; let them write logs
    install -d -m 755 -o 101 -g 101 /var/log/honeyweb

    ufw allow 80/tcp
    docker rm -f honeyweb 2>/dev/null || true
    docker run -d --name honeyweb --restart unless-stopped \
        -p 80:80 -p 443:443 \
        --memory 128m --cpus 0.5 \
        --read-only --tmpfs /var/cache/nginx --tmpfs /var/run \
        -v "$site/html:/usr/share/nginx/html:ro" \
        -v "$site/conf:/etc/nginx/conf.d:ro" \
        -v "$site/acme:/var/www/acme:ro" \
        -v /etc/letsencrypt:/etc/letsencrypt:ro \
        -v /var/log/honeyweb:/var/log/honeyweb \
        nginx:alpine
    sleep 3
    docker ps --filter name=honeyweb --format '{{.Names}}: {{.Status}}'
    log "Decoy website is live. Logs: /var/log/honeyweb/access-YYYY-MM-DD.log"
}

https() {
    # sudo bash setup.sh https <domain>  - after `web`, once <domain> points here
    # and the cloud firewall allows 443. Free Let's Encrypt certificate, renewed
    # automatically by certbot's systemd timer (which reloads nginx).
    local domain="${2:?usage: sudo bash setup.sh https <domain>}" site=/opt/honeyweb
    log "Getting a Let's Encrypt certificate for $domain"
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y certbot
    # no email: nothing personal attached to a honeypot's certificate
    certbot certonly --webroot -w "$site/acme" -d "$domain" \
        --non-interactive --agree-tos --register-unsafely-without-email \
        --deploy-hook "docker exec honeyweb nginx -s reload"

    log "Turning on HTTPS"
    sed "s/__DOMAIN__/$domain/g" "$site/conf/https.conf.template" > "$site/conf/https.conf"
    ufw allow 443/tcp
    docker exec honeyweb nginx -t
    docker exec honeyweb nginx -s reload
    systemctl list-timers certbot.timer --no-pager | head -2
    log "HTTPS is live: https://$domain/"
}

case "${1:-}" in
    prepare)  prepare ;;
    honeypot) honeypot ;;
    cowrie)   cowrie ;;
    web)      web ;;
    https)    https "$@" ;;
    *) echo "usage: sudo bash $0 prepare|honeypot|cowrie|web|https <domain>" >&2; exit 2 ;;
esac
