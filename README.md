# LogHound

[![CI](https://github.com/brita-tech/loghound/actions/workflows/ci.yml/badge.svg)](https://github.com/brita-tech/loghound/actions/workflows/ci.yml)

**A lightweight SIEM (security information & event management) system: ingest SSH, web server and honeypot logs, detect attacks with SQL, and triage alerts in a web dashboard. It runs on live data from its own internet-facing honeypot.**

PostgreSQL · FastAPI (Python) · React + TypeScript · Docker · Azure · GitHub Actions

![LogHound dashboard on live honeypot data: 177k events, honeypot logins per hour, alerts by severity and rule, attacker countries, and the highest-risk IPs (all known-bad on AbuseIPDB)](docs/screenshots/dashboard.png)

*Screenshots show LogHound on live data from [its honeypot](#live-honeypot). It was also tested on [a real attacked server's logs](#tested-on-real-attacks).*

## What it does

1. **Ingests logs.** Upload OpenSSH `auth.log`, nginx/Apache access logs, or Cowrie honeypot JSON. Each line is parsed into a normalized event and bulk-loaded with PostgreSQL `COPY` (~22k lines/s, tested to 2.1M events).
2. **Detects attacks.** Eight detection rules, each written as a PL/pgSQL function and mapped to a [MITRE ATT&CK](https://attack.mitre.org/) technique:

   | Rule | MITRE | Key SQL technique |
   |---|---|---|
   | SSH brute force | T1110.001 | Gaps-and-islands **twice**: failures → bursts → campaigns, so a returning attacker is one alert |
   | Password spraying | T1110.003 | Two-level gaps-and-islands (attempts → sprays → campaigns), `COUNT(DISTINCT)` + attempts-per-user ratio in `HAVING` |
   | Successful login after brute force | T1078 | Joining events back to earlier alerts, `DISTINCT ON` |
   | Impossible travel | T1078 | `LAG()` per user + haversine distance + `LATERAL` GeoIP lookup |
   | First login from a new country | T1078 | `row_number()` per (user, country) + `count(*)` over preceding rows as a baseline |
   | Web directory scanning | T1595.003 | Gaps-and-islands over a partial index on 404s, `mode() WITHIN GROUP` |
   | SQL injection attempts | T1190 | Regex behind a cheap keyword prefilter (10.6× faster, see [Performance](#performance)) |
   | Malware download (honeypot) | T1105 | Joins captured files to their type and VirusTotal verdict; `UNION ALL` of downloads, uploads, echo-written binaries and download commands |

   **Severity is scored per alert**, not fixed per rule: a 20-attempt brute force is *low*, 1,000+ attempts or any attempt on a real account (one that has logged in before) is *high*, and a malware alert is *high* only if a real executable was captured. AbuseIPDB marking the IP as known-bad raises it one level. Each alert says why.

3. **Enriches with threat intel.** Attacker IPs are checked against [AbuseIPDB](https://www.abuseipdb.com) (country, ISP, abuse reports) and captured malware against [VirusTotal](https://www.virustotal.com) (by hash only). Both are cached in Postgres with a daily API budget.
4. **Supports triage.** Analysts review alerts with their raw log evidence, replay honeypot sessions step by step, change status (one at a time or in bulk), assign owners, add notes, and export filtered events to CSV. Every change lands in an append-only audit log.

## Live honeypot

LogHound watches its own honeypot: a small Azure VM that pretends to be a badly secured Debian web server ([`honeypot/`](honeypot/)).

- **Fake SSH and Telnet** ([Cowrie](https://github.com/cowrie/cowrie)) on ports 22 and 23. Bots "log in" to a fake shell, and every command and file transfer is recorded. Its identity (hostname, kernel, SSH ciphers, `/etc/os-release`) was changed from Cowrie's defaults, which bots use to spot honeypots.
- **A decoy HTTPS website** (static nginx, nothing to exploit) with bait pages scanners look for: a WordPress login, phpMyAdmin, and "leaked" `/.env` and `/.git/config` files with fake values.
- **The real admin SSH** is on another port, keys only. Captured malware never leaves the VM: [`tools/sync_honeypot.sh`](tools/sync_honeypot.sh) pulls only the logs and each file's hash, size and type.

**The first three full days (Dec 8–10, 2026):**

- **176,972 events from 644 IPs**, about 59,000 a day. 10,134 bot logins and 138,314 commands typed.
- **Volume is concentrated:** 4 IPs in Vietnam sent 41% of all events. The US had the most attacker IPs (189) but under 1% of the events.
- **67% of attacker IPs were already reported** as abusive on AbuseIPDB (444 of 667).
- **741 sessions from 12 IPs dropped malware.** VirusTotal identified **Mirai** botnet builds for routers and cameras (`trojan.mirai/ddos`, `trojan.mirai/gafgyt`) and **crypto miners disguised as `sshd`** (flagged by up to 49 of 64 engines).
- **Bots defend their turf:** Mirai sessions run a "killer" loop over `/proc` that finds and kills competing malware before installing their own. Bots on devices without `wget` rebuild the binary with `echo`, chunk by chunk; LogHound treats those writes as malware too.
- **A false positive, found and fixed:** 23 of the first 39 malware alerts were bots "testing" downloads from `1.1.1.1` (Cloudflare's DNS), which returns a web page, not malware. The rule now grades severity by what was actually captured: an executable is *high*, a web page *medium*, nothing *low*.

| Every honeypot session, filterable | One attack replayed: login, a miner uploaded as `sshd`, then run in the background |
|---|---|
| ![Honeypot sessions](docs/screenshots/sessions.png) | ![Session timeline](docs/screenshots/session-timeline.png) |

## Tested on real attacks

LogHound was run on **655,146 lines from a real internet-facing SSH server** ([Loghub](https://github.com/logpai/loghub) dataset, CC BY 4.0): 345,056 login events from 1,010 attacking IPs over four weeks. Full write-up: [`docs/REAL_DATA.md`](docs/REAL_DATA.md).

- **93.9% of attempts targeted `root`**; one IP tried it 86,294 times
- **0 false positives** on the server's 9 real users, and **0 compromises**
- **Threat intel today:** 93% of attempts came from Chinese IPs, 39% of attacker IPs are rented cloud servers (DigitalOcean the most common), and 204 of 206 attacker IPs from 2018 are clean on AbuseIPDB now, which shows how quickly IP reputation expires
- The real data exposed **3 bugs the synthetic data never did**, all fixed: rsyslog's `message repeated N times` lines hid 184,011 attempts (53% of the total), January timestamps sorted before December's, and per-burst alerting buried analysts in alerts. Grouping attacks into campaigns, per attacking `/24` network, cut total alerts from **766 to 373 (−51%)**

| Alert detail with raw log evidence | IP profile with activity heatmap |
|---|---|
| ![Alert detail](docs/screenshots/alert-detail.png) | ![IP profile](docs/screenshots/ip-profile.png) |
| **Alert queue** | **Each rule's live SQL, read from the database catalog** |
| ![Alert queue](docs/screenshots/alerts.png) | ![Detection rules](docs/screenshots/rules.png) |

## Features

**Database** ([ER diagram](docs/ERD.md))
- Normalized schema with `CHECK` constraints, foreign keys and cascades ([`db/init/01_schema.sql`](db/init/01_schema.sql))
- Idempotent detections: dedupe keys + `INSERT … ON CONFLICT DO UPDATE`, using `RETURNING (xmax = 0)` to count true inserts
- Incremental detection: each upload only rescans its own time window
- A materialized view with an explainable per-IP risk score, refreshed `CONCURRENTLY` via a `SECURITY DEFINER` function
- A second materialized view, `mv_sessions`, summarizes every honeypot session so the sessions list stays fast (~2 ms) as data grows
- Triggers for `updated_at`, status-change auditing, and an append-only audit table
- Indexes chosen per query: composite, partial, GiST (for `inet <<= cidr`) and trigram GIN (for `ILIKE`)
- Least-privilege roles: the app's DB user can't run DDL or delete events or audit records

**Backend (FastAPI)**
- Every query is parameterized, and dynamic `ORDER BY` / `WHERE` clauses are built with `psycopg.sql` from whitelists
- Keyset (seek) pagination on events: constant time at any depth, ~2,000× faster than `OFFSET` 2M rows deep
- Streaming CSV export through a server-side cursor (flat memory up to 500k rows), with CSV formula-injection protection
- Bulk alert updates in one `UPDATE … WHERE id = ANY(%s)`
- Third-party lookups (AbuseIPDB, VirusTotal) behind one function each, with validated input (no SSRF), cached results, a daily budget counted in the database, and the API keys kept server-side
- Authentication:
  - bcrypt password hashes
  - JWTs in an `httpOnly` + `SameSite=Strict` cookie, with the signing algorithm pinned
  - Per-IP/username login rate limiting
  - Constant-time responses, so attackers can't probe which usernames exist
- Role-based access (admin vs. analyst), security headers, and no stack traces leaked to clients

**Frontend (React + TypeScript)**
- Dashboard, alert queue with bulk triage, alert detail with evidence, notes and history, event explorer with CSV export, IP profiles with an activity heatmap, honeypot session list and step-by-step session replays, rule viewer (live SQL from `pg_get_functiondef`), drag-and-drop log upload, and audit log
- Filters live in the URL, so any view can be bookmarked or shared
- Color is never the only signal: severity always pairs an icon with a label

## Architecture

```mermaid
flowchart LR
    B[Browser<br/>React + TS] -->|/ static| N[nginx]
    B -->|/api| N
    N -->|proxy| A[FastAPI]
    A -->|psycopg pool<br/>loghound_app role| P[(PostgreSQL 17)]
    P --- R[detect_* functions<br/>run_detections()]
    P --- M[mv_ip_risk, mv_sessions<br/>materialized views]
    H[Azure honeypot<br/>Cowrie + nginx] -.->|sync_honeypot.sh<br/>logs + file metadata| A
    A -.->|hashes / IPs| T[VirusTotal<br/>AbuseIPDB]
```

Upload flow, all inside **one transaction**: parse → `COPY` into `events` → `run_detections(since)` → `refresh_ip_risk()` + `refresh_sessions()`. A failure anywhere rolls back the whole upload. The honeypot sync runs the same pipeline once per completed day of logs.

## Quick start

Requires Docker Desktop.

```bash
cp .env.example .env          # then set real secrets
docker compose up --build -d
docker compose exec api python -m scripts.seed   # ~140k events with 8 attack scenarios mixed in
```

- Website: http://localhost:8080. Sign in as `admin` or `analyst`, using the passwords in your `.env`.
- API docs: http://localhost:8000/api/docs
- SQL shell: `docker compose exec db psql -U loghound_owner -d loghound`
- Threat intel (optional): add a free [AbuseIPDB API key](https://www.abuseipdb.com/account/api) as `ABUSEIPDB_API_KEY` in `.env` and run `docker compose up -d`
- Malware identification (optional): add a free [VirusTotal API key](https://www.virustotal.com/gui/my-apikey) as `VIRUSTOTAL_API_KEY`
- Your own honeypot (optional): see the steps at the top of [`honeypot/setup.sh`](honeypot/setup.sh), then run `bash tools/sync_honeypot.sh`

For the large dataset, run `python -m scripts.seed --scale 15` on an empty database (~2.1M events, ~2 minutes). Sample files to try on the Upload page are in [`frontend/public/samples/`](frontend/public/samples/).

## Tests

```bash
docker compose exec api python -m pytest -v     # 121 tests: parsers, every detection rule, threat intel, VirusTotal, API security
cd frontend && npm test                          # unit tests
```

Each detection rule has a **positive** test and a **just-below-threshold negative** test, plus regression tests for the bugs found at scale. Tests run inside a transaction that is rolled back. CI runs everything on each push ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Performance

Measured with [`db/benchmarks.sql`](db/benchmarks.sql) on **2.1M events** (1.15 GB). Full write-up, including how the gap grows with table size: [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).

| Query | Before | After | Speedup |
|---|---|---|---|
| One IP's timeline | 124 ms (seq scan) | 1.2 ms (composite index) | ~100× |
| Path substring search (`ILIKE '%wp-login%'`) | 258 ms | 3.8 ms (trigram GIN) | ~68× |
| Events page 40,001: OFFSET vs keyset cursor | 145 ms | 0.07 ms | ~2,000× |
| SQL injection detection rule | 29,975 ms | 2,839 ms (keyword prefilter) | ~10.6× |

Testing at scale also caught a correctness bug: fixed time windows split one long attack into several alerts. The spray and scanning rules were rewritten with gaps-and-islands to fix it.

## Project layout

```
db/init/            schema, views, detection functions, roles (run on first DB start)
db/migrations/      upgrades for an existing database (fresh ones get everything from init/)
db/benchmarks.sql   EXPLAIN ANALYZE before/after index experiments
backend/app/        FastAPI app: parsers, ingest pipeline, routers, auth
backend/scripts/    attack-data generator, seed, file loader, threat-intel and VirusTotal enrichment
backend/tests/      pytest: parsers, detections, API security
frontend/src/       React app: pages/, components/, lib/
honeypot/           honeypot VM setup: Cowrie persona, decoy website, HTTPS
tools/              honeypot sync, scheduled sync, README screenshot capture (Playwright)
docs/               design decisions, ER diagram, performance, study guide
```

## Docs

- [`docs/DESIGN.md`](docs/DESIGN.md): why things are built the way they are, the trade-offs, and known limitations
- [`docs/ERD.md`](docs/ERD.md): database ER diagram
- [`docs/REAL_DATA.md`](docs/REAL_DATA.md): what LogHound found in a real attacked server's logs, and what the real data broke
- [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md): benchmarks and the SQL injection rule case study
- [`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md): how to read the codebase, and experiments that show why each security control matters
