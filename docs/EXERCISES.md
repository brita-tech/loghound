# Exercises: make this project yours

These are the parts you build yourself. Do them in order. Each one gives you something concrete to talk about in an interview ("here's a bug I found and how I measured the fix").

Commit after each exercise with a clear message, so your git history shows the progression.

---

## Exercise 0: Read the code in this order (2-3 hours)

1. `db/init/01_schema.sql`: draw the ER diagram yourself on paper or in dbdiagram.io, and save it as `docs/erd.png`.
2. `db/init/03_detections.sql`: for `detect_ssh_brute_force`, run each CTE on its own in psql and look at the intermediate results:
   ```sql
   SELECT src_ip, event_time,
          event_time - LAG(event_time) OVER (PARTITION BY src_ip ORDER BY event_time) AS gap
   FROM events WHERE event_type IN ('auth_failure','invalid_user') ORDER BY src_ip, event_time LIMIT 50;
   ```
3. `backend/app/ingest.py` → `routers/events.py` → `security.py`
4. `frontend/src/pages/Dashboard.tsx` → `AlertDetail.tsx`
5. `docs/DESIGN.md`. Try answering each "Q:" out loud *before* reading the answer.

**Done when** you can explain the full path of one log line, from the upload button to an alert on screen, without looking.

## Exercise 1: Break it on purpose (1 hour)

Learn the security features by trying to defeat them:
- Change `routers/events.py` to build the username filter with an f-string instead of `%s`. Run `pytest tests/test_api.py`. Which test catches it? Then revert.
- Try `UPDATE audit_log SET action = 'x';` in psql, and `DELETE FROM events;` as `loghound_app`. What stops each one?
- Remove `algorithms=[ALGORITHM]` from `jwt.decode`. Research "JWT algorithm confusion" and write two sentences on why that line matters.

## Exercise 2: Benchmark at scale (1-2 hours)

```bash
docker compose exec api python -m scripts.seed --scale 15 --force    # ~2M more events
docker compose exec -T db psql -U loghound_owner -d loghound < db/benchmarks.sql
```
Fill in the "At scale" table in `docs/PERFORMANCE.md`. Then answer in the doc: **which index gave the biggest speedup, and why does the gap grow with table size?** (Hint: O(n) vs O(log n).)

## Exercise 3: Fix the slow SQL injection rule (2-4 hours)

`EXPLAIN ANALYZE` shows Q5 taking about 2 seconds at 140k rows. Postgres uses the trigram index, but the index returns *every* row, so the regex runs 140k times. At 2M rows that's about 30 seconds, which hits the API's 30-second `statement_timeout`. The **Run all rules now** button will start failing.

Ideas to investigate (pick one, measure, explain):
- Why can't the trigram index narrow this regex? (Look at which branches have no 3-character literal, like `('|%27)`.)
- Add a cheap prefilter that most rows fail quickly, such as `http_path LIKE '%?%'` (no query string means no injection), *before* the regex.
- Lowercase the path once and use `~` instead of `~*`.
- Store a precomputed `has_query_string boolean` column, or a partial index on rows that have one.

**Done when** Q5 is at least 10x faster and `test_sql_injection_payloads` + `test_benign_paths_are_not_sql_injection` still pass. Record before/after in PERFORMANCE.md.

## Exercise 4: Fix the split password-spray alerts (2-3 hours)

A single 25-minute spray from `45.95.168.12` creates **3 alerts**, because `date_bin('10 minutes')` cuts it into fixed windows. Rewrite `detect_password_spray` to use **gaps and islands** like the brute-force rule: a spray continues while attempts are less than 5 minutes apart. Then filter islands with `count(DISTINCT username) >= 5`.

1. Write the failing test first in `tests/test_detections.py`: 21 usernames, 70 seconds apart, should give exactly **1** alert.
2. Make it pass. Keep `test_many_tries_against_one_user_is_not_a_spray` passing.
3. To reload a changed function without wiping the database, run psql as the owner and use `CREATE OR REPLACE FUNCTION ...`.

## Exercise 5: Write your own detection rule (3-5 hours) ⭐ most important

Pick one (or invent your own):
- **Web login brute force**: many `POST /login` requests answered with 401/403 from one IP.
- **First login from a new country**: a user's successful login from a country they've never logged in from before. (Hint: `NOT EXISTS` against their earlier logins.)
- **Off-hours admin login**: `root` or `deploy` logging in at 02:00-05:00 from a non-internal IP.
- **Vulnerability scanner user agents**: `sqlmap`, `nikto`, `gobuster`, `nmap` in the user agent.

Checklist:
- [ ] `detect_<name>(p_since timestamptz)` in `03_detections.sql`, idempotent with a dedupe key
- [ ] A row in `detection_rules`, with the right MITRE technique (look it up on attack.mitre.org)
- [ ] A positive test and a just-below-threshold negative test
- [ ] An attack scenario in `scripts/generate_logs.py`, so the demo data triggers it
- [ ] A line in the README rules table

## Exercise 6: Add a website feature (3-6 hours)

Pick one:
- **Bulk triage**: checkboxes on the Alerts page, plus "Mark selected as resolved". You'll need a new endpoint `PATCH /api/alerts` that takes a list of IDs (validate the list length!) and updates them in one statement with `WHERE id = ANY(%s)`.
- **Dashboard time range**: a "Last 24h / 7d / 30d" control that flows into the SQL as a parameter.
- **CSV export** of the filtered events, streamed with FastAPI's `StreamingResponse` (don't load 2M rows into memory).

## Exercise 7: Ship it (2-3 hours)

1. Create a **new GitHub repo**, push, and make sure the CI badge goes green. Add the badge to the README.
2. Take screenshots of the Dashboard, an Alert detail, and an IP profile into `docs/screenshots/`, and put the dashboard one at the top of the README.
3. Optional: deploy it. One free-tier option is Neon or Supabase (Postgres) + Render (API) + Render static site or Netlify (frontend). Set `COOKIE_SECURE=true` behind HTTPS, and put the live link in the README and on your resume.

---

## Resume bullets (fill in your real numbers after Exercises 2-5)

> **LogHound: Security Log Analysis Platform** | PostgreSQL, Python, FastAPI, React, TypeScript, Docker
> - Built a full-stack SIEM that ingests SSH and web server logs into PostgreSQL via bulk `COPY` (**N**M events) and detects **7** attack techniques mapped to MITRE ATT&CK using window functions, CTEs, and PL/pgSQL
> - Designed a normalized schema with partial, trigram, and GiST indexes; used `EXPLAIN ANALYZE` to cut IP-lookup latency **X×** and fixed a regex detection bottleneck (**A s → B ms**)
> - Developed a React/TypeScript dashboard for alert triage with keyset pagination, role-based access, and httpOnly-cookie JWT auth; hardened against SQLi, XSS, and CSRF with 40+ automated tests in GitHub Actions CI
