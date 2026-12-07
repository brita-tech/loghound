# LogHound

**A lightweight SIEM (security information & event management) system: ingest SSH and web server logs, detect attacks with SQL, and triage alerts in a web dashboard.**

PostgreSQL · FastAPI (Python) · React + TypeScript · Docker · GitHub Actions

<!-- TODO: add a screenshot of the dashboard here: docs/screenshots/dashboard.png -->

## What it does

1. **Ingests logs.** Upload OpenSSH `auth.log` or nginx/Apache access logs. Each line is parsed into a normalized event and bulk-loaded with PostgreSQL `COPY`.
2. **Detects attacks.** Six detection rules, each written as a PL/pgSQL function and mapped to a [MITRE ATT&CK](https://attack.mitre.org/) technique:

   | Rule | MITRE | Key SQL technique |
   |---|---|---|
   | SSH brute force | T1110.001 | Gaps-and-islands sessionization with `LAG()` + running `SUM()` |
   | Password spraying | T1110.003 | `date_bin()` time buckets, `COUNT(DISTINCT)` + ratio in `HAVING` |
   | Successful login after brute force | T1078 | Joining events back to earlier alerts, `DISTINCT ON` |
   | Impossible travel | T1078 | `LAG()` per user + haversine distance + `LATERAL` GeoIP lookup |
   | Web directory scanning | T1595.003 | Partial index on 404s, `mode() WITHIN GROUP` |
   | SQL injection attempts | T1190 | Case-insensitive regex over request paths |

3. **Supports triage.** Analysts review alerts with their raw log evidence, change status, assign owners, and add notes. Every change lands in an append-only audit log.

## Features

**Database**
- Normalized schema with `CHECK` constraints, foreign keys and cascades ([`db/init/01_schema.sql`](db/init/01_schema.sql))
- Idempotent detections: dedupe keys + `INSERT … ON CONFLICT DO UPDATE`, using `RETURNING (xmax = 0)` to count true inserts
- Incremental detection: each upload only rescans its own time window
- A materialized view with an explainable per-IP risk score, refreshed `CONCURRENTLY` via a `SECURITY DEFINER` function
- Triggers for `updated_at`, status-change auditing, and an append-only audit table
- Indexes chosen per query: composite, partial, GiST (for `inet <<= cidr`) and trigram GIN (for `ILIKE`)
- Least-privilege roles: the app's DB user can't run DDL or delete events or audit records

**Backend (FastAPI)**
- Every query is parameterized, and dynamic `ORDER BY` / `WHERE` clauses are built with `psycopg.sql` from whitelists
- Keyset (seek) pagination on the events table, and `count(*) OVER ()` for page totals on alerts
- Authentication:
  - bcrypt password hashes
  - JWTs in an `httpOnly` + `SameSite=Strict` cookie, with the signing algorithm pinned
  - Per-IP/username login rate limiting
  - Constant-time responses, so attackers can't probe which usernames exist
- Role-based access (admin vs. analyst), security headers, and no stack traces leaked to clients

**Frontend (React + TypeScript)**
- Dashboard, alert queue, alert detail with evidence and triage, event explorer, IP profiles with an activity heatmap, rule viewer (shows each rule's live SQL from `pg_get_functiondef`), log upload, and audit log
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
    P --- M[mv_ip_risk<br/>materialized view]
```

Upload flow, all inside **one transaction**: parse → `COPY` into `events` → `run_detections(since)` → `refresh_ip_risk()`. A failure anywhere rolls back the whole upload.

## Quick start

Requires Docker Desktop.

```bash
cp .env.example .env          # then set real secrets
docker compose up --build -d
docker compose exec api python -m scripts.seed   # ~140k events with attacks mixed in
```

- Website: http://localhost:8080. Sign in as `admin` or `analyst`, using the passwords in your `.env`.
- API docs: http://localhost:8000/api/docs
- SQL shell: `docker compose exec db psql -U loghound_owner -d loghound`

Sample files to try on the Upload page are in [`frontend/public/samples/`](frontend/public/samples/).

## Tests

```bash
docker compose exec api python -m pytest -v     # 39 tests: parsers, every detection rule, API security
cd frontend && npm test                          # unit tests
```

Each detection rule has a **positive** test and a **just-below-threshold negative** test. Tests run inside a transaction that is rolled back. CI runs everything on each push ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Performance

Measured with [`db/benchmarks.sql`](db/benchmarks.sql) on 140k events. See [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).

| Query | Without index | With index |
|---|---|---|
| One IP's timeline | 9.1 ms (seq scan) | 0.15 ms |
| Path substring search (`ILIKE '%wp-login%'`) | 48 ms | 0.4 ms (trigram GIN) |
| Events page 2001: OFFSET vs keyset cursor | 8.7 ms | 0.07 ms |

## Project layout

```
db/init/            schema, views, detection functions, roles (run on first DB start)
db/benchmarks.sql   EXPLAIN ANALYZE before/after index experiments
backend/app/        FastAPI app: parsers, ingest pipeline, routers, auth
backend/scripts/    attack-data generator + seed script
backend/tests/      pytest: parsers, detections, API security
frontend/src/       React app: pages/, components/, lib/
docs/               design decisions, performance notes, exercises
```

## Design notes

See [`docs/DESIGN.md`](docs/DESIGN.md) for why things are built the way they are, the trade-offs, and known limitations.
