# The decoy site itself, shared by the HTTP (nginx.conf) and HTTPS (https.conf)
# servers. Not *.conf, so nginx only loads it where it's included.
server_tokens off;                       # don't advertise the nginx version
absolute_redirect off;                   # Location: /wp-login.php, not an internal host name
root /usr/share/nginx/html;

access_log /var/log/honeyweb/access-$logdate.log combined;
error_log  /dev/stderr warn;

client_max_body_size 64k;                # bots don't get to upload anything big
client_body_timeout 10s;
client_header_timeout 10s;

location = / { try_files /index.html =404; }

# the decoy login form: always "fails", like a wrong password would
location = /login { return 401; }

# --- bait: the pages scanners look for most ------------------------------------
# A 404 makes a bot move on; a page that looks real makes it try the next
# step (log in, exploit, upload), which is what we want to see. All static:
# no PHP, no database. A POST just gets the same page back with 200 (the
# error_page trick), the way a failed login looks on the real thing.
error_page 405 =200 $uri;

location ~ \.php$ {
    default_type text/html;
    add_header X-Powered-By "PHP/8.2.26" always;
    try_files $uri =404;
}
location = /wp-admin  { return 302 /wp-login.php?redirect_to=%2Fwp-admin%2F; }
location ^~ /wp-admin/ { return 302 /wp-login.php?redirect_to=%2Fwp-admin%2F; }
location = /phpmyadmin { return 301 /phpmyadmin/; }
location = /phpmyadmin/ { default_type text/html; try_files /phpmyadmin/index.php =404; }

# leaked-secrets bait: fake values that point nowhere (stored under neutral
# names in the repo so they never look like real secrets there)
location = /.env       { default_type text/plain; try_files /decoy-env =404; }
location = /.git/config { default_type text/plain; try_files /decoy-git-config =404; }
location ^~ /decoy-     { return 404; }      # only reachable at the bait URLs

# everything else that isn't a real static file is a 404 (scanners probing
# /xmlrpc.php, /.aws/credentials, /cgi-bin/ ... - exactly what we want logged)
location / { try_files $uri =404; }
