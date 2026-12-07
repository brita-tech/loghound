"""Generate realistic SSH auth logs + web access logs with attacks mixed in.

    python -m scripts.generate_logs --days 7 --scale 1 --out data/

Normal traffic: employees logging in during work hours (with occasional typos),
and web visitors browsing a small store. Injected attack scenarios:

  1. SSH brute force (no success)            -> ssh_brute_force
  2. SSH brute force that SUCCEEDS            -> ssh_brute_force + compromise_after_brute_force
  3. Password spraying                        -> password_spray
  4. Impossible travel (NY -> Moscow in 25m)  -> impossible_travel
  5. Directory scanning with gobuster         -> web_scanning
  6. SQL injection probing                    -> sql_injection_attempt
  7. "Low and slow" botnet, 3 tries per IP    -> intentionally BELOW thresholds (no alert)
  8. carol logs in from London (plausible     -> new_country_login (but NOT impossible_travel)
     by plane, but a country she never uses)

Output is deterministic for a given --seed so tests and demos are reproducible.
"""
from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

EMPLOYEES = {
    # user: (home network prefix, typical first login hour)
    "alice": ("24.50", 8), "bob": ("66.30", 9), "carol": ("71.90", 8), "dave": ("98.40", 10),
    "erin": ("24.50", 9), "frank": ("24.50", 7), "grace": ("71.90", 9), "heidi": ("98.40", 11),
    "ivan": ("24.50", 8), "judy": ("66.30", 10), "deploy": ("10.0", 2), "backup": ("10.0", 1),
}
VISITOR_NETS = ["24.50", "66.30", "71.90", "98.40", "81.2", "103.20", "177.10"]
SPRAY_USERS = ["admin", "root", "test", "user", "oracle", "postgres", "ubuntu", "git", "jenkins",
               "ftp", "guest", "support", "webmaster", "mysql", "nagios", "pi", "ansible", "hadoop"]
PAGES = ["/", "/products", "/products/1", "/products/2", "/products/7", "/cart", "/about",
         "/contact", "/search?q=shoes", "/search?q=jacket", "/static/app.js", "/static/style.css",
         "/static/logo.png", "/api/products?page=2", "/login", "/account"]
SCAN_PATHS = ["/admin", "/.env", "/.git/config", "/wp-login.php", "/wp-admin/", "/phpmyadmin/",
              "/backup.zip", "/config.php", "/server-status", "/.aws/credentials", "/api/v1/users",
              "/debug", "/console", "/actuator/env", "/.DS_Store", "/db.sql", "/old/", "/test/",
              "/administrator/", "/cgi-bin/", "/shell.php", "/uploads/", "/install.php", "/.htpasswd"]
SQLI_PATHS = [
    "/products?id=1%27%20OR%20%271%27=%271",
    "/products?id=1+UNION+SELECT+username,password+FROM+users--",
    "/search?q=%27%20or%201=1--",
    "/products?id=1%20AND%20SLEEP(5)",
    "/products?id=1%20UNION%20ALL%20SELECT%20NULL,table_name%20FROM%20information_schema.tables",
    "/login?user=admin%27--&pass=x",
    "/products?id=1;%20DROP%20TABLE%20orders",
]
BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]


class Gen:
    def __init__(self, start: datetime, days: int, scale: float, seed: int):
        self.r = random.Random(seed)
        self.start, self.days, self.scale = start, days, scale
        self.ssh: list[tuple[datetime, str]] = []
        self.web: list[tuple[datetime, str]] = []

    # --- helpers -----------------------------------------------------------
    def ip(self, prefix: str) -> str:
        parts = prefix.split(".")
        while len(parts) < 4:
            parts.append(str(self.r.randint(1, 254)))
        return ".".join(parts)

    def sshd(self, t: datetime, msg: str) -> None:
        self.ssh.append((t, f"{t.isoformat(timespec='seconds')} auth-server-01 sshd[{self.r.randint(1000, 65000)}]: {msg}"))

    def ssh_fail(self, t, user, ip, invalid=False):
        who = f"invalid user {user}" if invalid else user
        self.sshd(t, f"Failed password for {who} from {ip} port {self.r.randint(30000, 65000)} ssh2")

    def ssh_ok(self, t, user, ip, method="password"):
        self.sshd(t, f"Accepted {method} for {user} from {ip} port {self.r.randint(30000, 65000)} ssh2")

    def http(self, t, ip, method, path, status, ua, size=None):
        size = size if size is not None else (self.r.randint(200, 40000) if status == 200 else self.r.randint(0, 600))
        ts = t.strftime("%d/%b/%Y:%H:%M:%S +0000")
        self.web.append((t, f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'))

    def at(self, day: float, hour: float) -> datetime:
        return self.start + timedelta(days=day, hours=hour)

    # --- normal traffic -----------------------------------------------------
    def normal_ssh(self):
        for day in range(self.days):
            for user, (net, first_hour) in EMPLOYEES.items():
                home_ip = self.ip(net) if net != "10.0" else f"10.0.0.{10 + list(EMPLOYEES).index(user)}"
                logins = self.r.randint(1, 4) if user not in ("deploy", "backup") else 6
                for _ in range(logins):
                    t = self.at(day, first_hour + self.r.random() * 9)
                    if self.r.random() < 0.12:  # human typo, then success
                        for k in range(self.r.randint(1, 3)):
                            self.ssh_fail(t - timedelta(seconds=10 * (k + 1)), user, home_ip)
                    self.ssh_ok(t, user, home_ip, "publickey" if user in ("deploy", "backup") else "password")

    def normal_web(self):
        visitors = [self.ip(self.r.choice(VISITOR_NETS)) for _ in range(int(600 * self.scale) + 50)]
        n = int(20000 * self.days * self.scale)
        for _ in range(n):
            day = self.r.randrange(self.days)
            hour = min(23.99, max(0.0, self.r.gauss(14, 4.5)))  # busier mid-day
            t = self.at(day, hour)
            path = self.r.choice(PAGES)
            status = self.r.choices([200, 304, 404, 500], weights=[86, 10, 3.5, 0.5])[0]
            method = "POST" if path in ("/login", "/cart") and self.r.random() < 0.4 else "GET"
            self.http(t, self.r.choice(visitors), method, path, status, self.r.choice(BROWSER_UAS))

    # --- attacks -------------------------------------------------------------
    def brute_force(self, day, hour, ip, users, attempts, success_user=None):
        t = self.at(day, hour)
        for _ in range(attempts):
            t += timedelta(seconds=self.r.uniform(0.5, 6))
            user = self.r.choice(users)
            self.ssh_fail(t, user, ip, invalid=user not in EMPLOYEES)
        if success_user:
            self.ssh_ok(t + timedelta(seconds=4), success_user, ip)

    def attacks(self):
        d = self.days
        self.brute_force(min(1, d - 1), 3.2, "185.220.101.47", ["root", "admin", "ubuntu"], int(220 * self.scale) + 20)
        self.brute_force(max(0, d - 3), 2.5, "116.30.8.199", ["deploy", "root"], 64, success_user="deploy")
        # follow-up activity by the attacker after getting in
        self.ssh_ok(self.at(max(0, d - 3), 4.1), "deploy", "116.30.8.199")

        # password spray: one attempt per user, spaced > 60s apart so it slips
        # under the brute-force rule - the spray rule has to catch it instead
        t = self.at(min(2, d - 1), 22.0)
        for user in SPRAY_USERS + ["alice", "bob", "carol"]:
            t += timedelta(seconds=self.r.uniform(65, 85))
            self.ssh_fail(t, user, "45.95.168.12", invalid=user not in EMPLOYEES)

        # impossible travel: bob in New York, then "Moscow" 25 minutes later
        t = self.at(max(0, d - 2), 15.0)
        self.ssh_ok(t, "bob", "66.30.12.40")
        self.ssh_ok(t + timedelta(minutes=25), "bob", "85.140.77.3")

        # new country: carol (Buffalo) logs in from London late at night. Her
        # last Buffalo login was 7+ hours earlier, so ~800 km/h - possible by
        # plane, so impossible travel stays quiet; the new-country rule fires.
        self.ssh_ok(self.at(d - 1, 23.9), "carol", "81.2.55.10")

        # directory scanning
        t = self.at(min(1, d - 1), 13.0)
        for _ in range(int(350 * self.scale) + 50):
            t += timedelta(seconds=self.r.uniform(0.05, 0.6))
            path = self.r.choice(SCAN_PATHS)
            self.http(t, "103.20.44.81", "GET", path, 403 if path == "/server-status" else 404, "gobuster/3.6")

        # SQL injection probing
        t = self.at(max(0, d - 1), 10.0)
        for _ in range(25):
            t += timedelta(seconds=self.r.uniform(2, 30))
            self.http(t, "177.10.200.9", "GET", self.r.choice(SQLI_PATHS), self.r.choice([200, 500, 400]),
                      "sqlmap/1.8.11#stable (https://sqlmap.org)")

        # low-and-slow botnet: under every threshold on purpose
        for _ in range(40):
            t = self.at(self.r.randrange(d), self.r.uniform(0, 24))
            ip = self.ip("81.2")
            for k in range(3):
                self.ssh_fail(t + timedelta(minutes=7 * k), "root", ip, invalid=False)

    def build(self):
        self.normal_ssh()
        self.normal_web()
        self.attacks()
        self.ssh.sort()
        self.web.sort()
        return [line for _, line in self.ssh], [line for _, line in self.web]


def generate(days: int = 7, scale: float = 1.0, seed: int = 42, end: datetime | None = None):
    end = (end or datetime.now(timezone.utc)).replace(minute=0, second=0, microsecond=0)
    start = (end - timedelta(days=days)).replace(hour=0)
    return Gen(start, days, scale, seed).build()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--scale", type=float, default=1.0, help="multiplies web traffic volume")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", type=Path, default=Path("data"))
    args = ap.parse_args()
    ssh, web = generate(args.days, args.scale, args.seed)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "auth.log").write_text("\n".join(ssh) + "\n", encoding="utf-8")
    (args.out / "access.log").write_text("\n".join(web) + "\n", encoding="utf-8")
    print(f"wrote {len(ssh):,} ssh lines and {len(web):,} web lines to {args.out}/")


if __name__ == "__main__":
    main()
