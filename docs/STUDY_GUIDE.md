# Study guide

How to read this codebase, plus hands-on experiments that show *why* each design choice matters. Pair it with the "Q:" sections in [`DESIGN.md`](DESIGN.md).

## 1. Read the code in this order

1. [`db/init/01_schema.sql`](../db/init/01_schema.sql) together with the [ER diagram](ERD.md)
2. [`db/init/03_detections.sql`](../db/init/03_detections.sql): for `detect_ssh_brute_force`, run each CTE on its own in psql and look at the intermediate results:
   ```sql
   SELECT src_ip, event_time,
          event_time - LAG(event_time) OVER (PARTITION BY src_ip ORDER BY event_time) AS gap
   FROM events WHERE event_type IN ('auth_failure','invalid_user') ORDER BY src_ip, event_time LIMIT 50;
   ```
3. [`backend/app/ingest.py`](../backend/app/ingest.py) → [`routers/events.py`](../backend/app/routers/events.py) → [`security.py`](../backend/app/security.py)
4. [`frontend/src/pages/Dashboard.tsx`](../frontend/src/pages/Dashboard.tsx) → [`AlertDetail.tsx`](../frontend/src/pages/AlertDetail.tsx)

**Check yourself:** explain the full path of one log line, from the upload button to an alert on screen.

## 2. Break it on purpose

Each experiment removes a protection and shows what catches it. Revert after each one (`git checkout -- <file>`).

| Try this | What happens |
|---|---|
| In `routers/events.py`, build the username filter with an f-string instead of `%s` | `test_sql_metacharacters_in_text_filters_are_treated_literally` fails: `x' OR '1'='1` now returns every row |
| In psql, run `UPDATE audit_log SET action = 'x';` | The `audit_immutable` trigger raises `audit_log is append-only` |
| Connect as the app role (`psql -U loghound_app -d loghound`) and run `DELETE FROM events;` | `permission denied`: the role was never granted DELETE |
| Remove `algorithms=[ALGORITHM]` from `jwt.decode` | Research "JWT algorithm confusion": the pinned algorithm stops forged tokens |
| Remove `csv_safe()` from the CSV export and add an event with user agent `=1+1` | Open the CSV in Excel: the cell runs as a formula |
| Change `detect_password_spray` back to `date_bin('10 minutes', ...)` | `test_long_slow_spray_is_one_alert_not_several` fails: 3 alerts instead of 1 |
| In `detect_sql_injection`, replace the `CASE WHEN` with a plain `AND` | Same result, but run `EXPLAIN ANALYZE`: the planner may run the regex first |

## 3. Reproduce the performance results

```bash
docker compose down -v && docker compose up -d
docker compose exec api python -m scripts.seed --scale 15      # ~2.1M events
docker compose exec -T db psql -U loghound_owner -d loghound < db/benchmarks.sql
```
Compare your numbers with [`PERFORMANCE.md`](PERFORMANCE.md). Absolute times depend on your machine; the ratios should be close.

## 4. Run it on real attack data

See [`REAL_DATA.md`](REAL_DATA.md#reproduce-it): load 655k lines from a real SSH server in about 15 seconds, then compare your alert counts with the write-up.

## 5. Ideas for extending it

- **Group campaigns by /24 subnet** instead of single IP (attackers rotating through one network, see `REAL_DATA.md`)

- A **web login brute force** rule (`POST /login` answered with 401/403, many times from one IP)
- **Off-hours admin logins** (`root`/`deploy` logging in at 02:00-05:00 from a non-internal IP)
- **Partition `events` by month** (`PARTITION BY RANGE (event_time)`) and add a retention job
- **Line-level dedupe:** hash each raw line into a unique column, so uploading the same file twice is harmless
- **Deploy it:** Neon or Supabase (Postgres) + Render (API + static site), with `COOKIE_SECURE=true` behind HTTPS
