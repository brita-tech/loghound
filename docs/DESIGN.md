# Design decisions (and how to explain them in an interview)

Read this alongside the code. Each section covers what was built, why, what the alternative was, and the question an interviewer is likely to ask about it.

---

## 1. Why detections live in the database, not in Python

The rules are PL/pgSQL functions (`db/init/03_detections.sql`). The alternative was to load events into Python and loop over them.

- **Data locality.** The events are already in Postgres. Shipping 2M rows to Python just to count failures per IP wastes I/O and memory.
- **Set-based thinking.** "Group failures into bursts" is one window-function query, instead of a hand-written loop with state.
- **Transactions.** The upload, the detections, and the risk refresh commit together or not at all.

**Trade-off:** SQL rules are harder for non-engineers to write than something like Sigma/YAML rules, and they couple the rules to Postgres.

> **Q: Why not do this in Python or pandas?**
> The work is aggregations over large sets, which is exactly what the database is optimized for, and it avoids moving the data. I'd move to a stream processor (Kafka + Flink) if I needed real-time detection at millions of events per second.

## 2. Brute force = the "gaps and islands" problem

`detect_ssh_brute_force` has to group one IP's failed logins into bursts, where a burst ends after a gap of more than 60 seconds:

1. `LAG(event_time) OVER (PARTITION BY src_ip ORDER BY event_time)` gives each row the previous failure's time.
2. A `CASE` marks a row `1` if the gap is over 60s, meaning a new burst starts.
3. A running `SUM()` of those flags gives every row a burst number.
4. `GROUP BY src_ip, burst_id HAVING count(*) >= 10` keeps only real bursts.

> **Q: Why not just count failures per hour?**
> Fixed windows split an attack that crosses a boundary (10:55 to 11:05) into two halves, and each half can fall under the threshold. Sessionizing on gaps follows the attack's real shape. The password-spray and web-scanning rules originally used fixed windows (`date_bin`), and you could see the downside: one 25-minute spray produced 3 alerts, and at 2.1M events one 29-minute scan produced 6. Both were rewritten with gaps-and-islands, with regression tests for long attacks.

## 2b. Alert fatigue: grouping bursts into campaigns

On real data, one alert per burst produced 571 alerts for 186 IPs (31 for one attacker), because attackers return session after session for days. I measured first: widening the burst gap to an hour still left 31 alerts for that IP. So the rule applies gaps-and-islands **twice**: failures → bursts (60 s gap), then bursts → campaigns (24 h gap), with one alert per campaign. Result: 306 alerts, at most 11 per IP. The password-spray rule uses the same two levels (sprays → campaigns): 195 → 136 alerts.

> **Q: Why group by /24 instead of widening the time window?**
> The remaining duplicates came from attackers rotating through neighbouring addresses, not from long pauses. Widening the window would merge unrelated attacks days apart; grouping by network targets the actual cause. A burst is still per IP (it's one connection source), and only campaigns are per network, with the gap measured against the running max end time since sibling IPs overlap. Real data: 442 → 373 alerts.

> **Q: Why not just raise the threshold?**
> Thresholds change *what* counts as an attack. Grouping changes how many times you're told about the *same* attack. Raising the threshold would hide slow attackers; grouping keeps every attack visible but reports it once. That's why production SIEMs have alert grouping or suppression.

## 2c. Severity is scored per alert, not fixed per rule

Originally every brute-force alert was "high" because severity belonged to the rule. On the real data that meant 373 identical "high" alerts, so severity couldn't help anyone prioritize. Now each detection function scores its own alerts from what the attack did, with thresholds taken from the real data's distribution:

- **Brute force:** low under 100 attempts; medium at 100+ or 3+ bursts; high at 1,000+ or if any targeted username is a **real account** (one with a successful login). Guessing `root` on a server where root never logs in is noise; guessing `curi`, an actual user, means the attacker knows something.
- **Password spray:** low; medium at 20+ usernames or 3+ sprays; high if a real account was targeted.
- **Threat intel raises severity one level** if AbuseIPDB rates the IP known-bad (75%+). That happens in the `v_alerts` view at read time, so intel that arrives *after* detection still counts, with no re-scoring job.

Result on the real data: 373 "high" became **23 high, 114 medium, 236 low**. Each alert stores a `severity_reason`, shown next to its badge.

> **Q: Why compute the intel boost in the view instead of storing it?**
> Enrichment runs separately from detection, and reputation changes over time. Storing the boosted severity would need a job to re-score alerts whenever intel changes. Computing it at read time from the cache is always current, and it's cheap: one indexed join on the primary key.

## 3. Idempotent, incremental detection

- Every alert has a `dedupe_key` (rule + IP + burst start) with a `UNIQUE` constraint. Re-running a rule hits `ON CONFLICT` instead of creating a duplicate.
- `DO UPDATE ... WHERE EXCLUDED.event_count > alerts.event_count` grows an alert when new log lines extend the same attack.
- `RETURNING (xmax = 0)` tells inserted rows (xmax = 0) apart from updated ones, so the function can report how many alerts are *new*.
- Rules take `p_since`, and an upload only rescans from one hour before its first event. Detection cost grows with the upload size, not with the total table size.

> **Q: What happens if the same file is uploaded twice?**
> The events are duplicated (there's no line-level dedupe; see the limitations below), but the alerts aren't, because the same attack produces the same dedupe key.

## 4. Schema and constraints

- **3NF.** Sources, batches, events, rules, alerts, notes and users are separate tables. Rule severity and name live once, in `detection_rules`; the `v_alerts` view joins them back for reading.
- **The database enforces invariants itself:** `CHECK (http_status BETWEEN 100 AND 599)`, `CHECK (last_seen >= first_seen)`, and "web events must have an HTTP status, auth events must not". Bad data is rejected even if a bug gets past the API.
- **Native types:** `INET` and `CIDR` for IPs give validation for free, `<<=` for "IP is in this subnet", and GiST indexing. `TIMESTAMPTZ` everywhere, never naive timestamps. `JSONB` for rule-specific alert details, since each rule records different facts.

> **Q: Why JSONB for `details` instead of columns?**
> Each rule records different evidence: travel speed, sample paths, usernames. I only display those fields; I never filter or join on them. Fields used in `WHERE` clauses (ip, user, time, status) are real columns with indexes.

## 5. Indexes, each justified by a query

| Index | Serves |
|---|---|
| `(event_time DESC, id DESC)` | Event explorer ordering + keyset pagination |
| `(src_ip, event_time)` | IP profile, alert evidence, brute force partitions |
| `(event_type, event_time)` | Rule scans filtered by type and time |
| `(src_ip, event_time) WHERE http_status = 404` | **Partial index**: only 404 rows (~4% of the table), used by the web scanning rule |
| GIN `gin_trgm_ops` on `http_path` | `ILIKE '%…%'` substring search (a B-tree can't help with a leading `%`) |
| GiST on `ip_geo.network` | Longest-prefix GeoIP lookups |

Indexes aren't free: each one slows down `COPY` and takes disk space. That's why there's no index on `user_agent` or `raw`, since nothing filters on them.

> **Q: How do you know an index is used?**
> `EXPLAIN (ANALYZE, BUFFERS)`. See `db/benchmarks.sql`, which drops an index *inside a transaction*, measures, and rolls back. The SQL-injection rule is an example where `EXPLAIN` shows the trigram index being chosen but doing nothing useful: it matched every row. See the case study in `PERFORMANCE.md`.

## 6. Keyset pagination

`OFFSET 100000` makes Postgres read and discard 100,000 rows. Instead, the client sends the `(event_time, id)` of the last row it saw, and the API asks for `WHERE (event_time, id) < (…)`. That's a row-value comparison, and it maps directly onto the composite index. Measured: 8.7 ms with OFFSET vs 0.07 ms with keyset, at page 2001.

**Trade-off:** you can't jump straight to page 500. That's fine for scrolling through logs. The alerts list *does* use OFFSET, because there are few alerts and page numbers are useful there.

## 7. Materialized view for risk scores

`mv_ip_risk` aggregates the entire events table per IP. Computing that on every dashboard load would be slow at scale, so it's precomputed and refreshed after each upload.

- `REFRESH ... CONCURRENTLY` lets readers keep using the old version during a refresh. It requires a unique index on the view.
- The app's DB role doesn't own the view, so refresh goes through a `SECURITY DEFINER` function with a pinned `search_path`. Without the pin, an attacker who could create objects could hijack what the function resolves to.

**Trade-off:** risk scores are only as fresh as the last refresh (eventual consistency).

## 8. Security choices

| Threat | Defense |
|---|---|
| SQL injection | All values are bound parameters. Identifiers and sort orders come from server-side whitelists (`SORTS[sort]`). User IPs are validated with Python's `ipaddress` before reaching SQL. Tests send injection payloads and expect a 422 or an empty result. |
| Stolen session via XSS | JWT lives in an `httpOnly` cookie, so JS can't read it. React escapes all output, and notes render as text, never HTML. A CSP header comes from nginx. |
| CSRF | `SameSite=Strict` cookie plus JSON-only endpoints. |
| Password cracking | bcrypt (cost 12), per-(IP, username) rate limiting, and failed logins written to the audit log. |
| Username enumeration | Same error message for both cases, and a dummy bcrypt check when the user doesn't exist, so response times match. |
| JWT "alg: none" / algorithm confusion | `jwt.decode(..., algorithms=["HS256"])` is pinned. |
| Compromised app server | The DB role can't run DDL or delete events/audit rows, and a trigger makes `audit_log` append-only. The API container runs as a non-root user. |
| Info leaks | A generic 500 handler (no stack traces), plus `nosniff`, `X-Frame-Options`, `Referrer-Policy` and `Cache-Control: no-store`. |
| Secrets in git | Everything comes from `.env` (gitignored), and startup fails if `JWT_SECRET` is under 32 characters. |

> **Q: Why is the rate limiter in memory? What breaks?**
> With several API replicas, each one keeps its own counts, so an attacker gets N× the attempts. It also resets on restart. In production I'd move it to Redis or the database.

## 9. Threat intelligence (AbuseIPDB)

- **Cache in Postgres, not memory.** `ip_reputation` stores each lookup for 24 h. Opening the same attacker's page 50 times costs one API call.
- **The budget is counted from the cache table** (`checked_at >= today`), so the free tier's 1,000 lookups/day can't be exceeded by restarts or by running several API servers.
- **Spend the budget where it matters:** the enrich job checks IPs ordered by alert severity, then volume.
- **Safe outbound calls:** the URL is a constant, the IP is parsed by `ipaddress` first (no SSRF), private IPs are never sent, and the key never leaves the server.
- **Graceful when off:** without a key, everything works and the UI explains how to enable it.
- **Feeds back into SQL:** `abuse_confidence / 5` is part of the risk score, and `geo_lookup()` falls back to the intel country (country only, so distance-based rules don't pretend to know a city).

> **Q: Why not look up every IP during upload?**
> A real log has thousands of IPs; the free tier allows 1,000 lookups a day, and uploads would wait on a third-party API. Enrichment is a separate, prioritized step, and detection never depends on an outside service being up.

## 10. Frontend choices

- **No state library.** A small `useApi` hook and URL search params cover everything. Filters in the URL make views shareable and keep the back button working.
- **`cancelled` flag in effects**, so a slow response for an old filter can't overwrite a newer one (a race condition).
- **Accessible color.** Severity uses a reserved status palette, always paired with a shape icon and a text label. Chart series colors are never reused for status.

## Known limitations (be honest about these in interviews)

- **SQL injection detection still reads every row.** The keyword prefilter made it 10.6x faster (30 s to 2.8 s at 2.1M events), but it still scans the table on "Run all rules". Uploads only scan their own time window, so normal use is fine. The next step would be flagging suspicious paths at ingest time with a partial index on the flag.
- **The new-country rule reads each user's full login history** (it needs the baseline). That's fine because successful logins are a tiny share of events, but it would need a per-user summary table at very large scale.
- **The login rate limiter is in memory,** so it doesn't work across multiple API replicas (see section 8).
- **No line-level dedupe:** uploading the same file twice duplicates events. A fix would hash each raw line into a unique column.
- **Campaigns group a whole /24.** That merges attackers who rotate addresses, but it can also merge unrelated machines in one cloud range. Each alert lists its IPs so an analyst can tell them apart.
- **Classic syslog timestamps have no year or timezone.** The parser handles the Dec → Jan rollover, but the first line's year must be given (`--year`), and times are assumed to be UTC.
- **Brute-force campaigns longer than 7 days** can be split into two alerts on incremental runs, because uploads only look back 7 days to keep detection fast.
- **The GeoIP table is a small sample,** not real data. Real deployments would load MaxMind GeoLite2.
- **The events table will outgrow a single table.** The next step is declarative partitioning by month (`PARTITION BY RANGE (event_time)`), which makes dropping old data instant (retention).
