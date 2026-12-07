# Performance notes

All numbers come from [`db/benchmarks.sql`](../db/benchmarks.sql), which drops each index **inside a transaction**, measures, and rolls back. Run it yourself:

```bash
docker compose exec api python -m scripts.seed --scale 15          # ~2.1M events (on an empty DB)
docker compose exec -T db psql -U loghound_owner -d loghound < db/benchmarks.sql
```

Hardware: a Windows laptop running Docker Desktop (WSL2), PostgreSQL 17 with default settings. Absolute times will vary; the ratios are the point.

## Results at 2.1M events (1.15 GB including indexes)

| # | Query | Without | With | Speedup |
|---|---|---|---|---|
| Q1 | One IP's full timeline | 124 ms (parallel seq scan) | 1.2 ms (`idx_events_ip_time`) | **~100×** |
| Q2 | Events page 2,001 (100k rows deep): OFFSET vs keyset | 13.4 ms | 0.07 ms | ~200× |
| Q2c | Events page 40,001 (2M rows deep): OFFSET vs keyset | 145 ms | 0.07 ms | **~2,000×** |
| Q4 | `http_path ILIKE '%wp-login%'` | 258 ms (seq scan) | 3.8 ms (trigram GIN) | **~68×** |
| Q5 | SQL injection detection (single-threaded, like the rule) | 29,975 ms | 2,839 ms | **~10.6×** |

## Scaling from 140k to 2.1M events (15× more data)

| Query | 140k | 2.1M | Growth |
|---|---|---|---|
| Q1 with index | 0.15 ms | 1.2 ms | ~8×: the IP has 15× more events to return, but finding them is O(log n) |
| Q1 without index | 9.1 ms | 124 ms | ~14×: a seq scan is O(n) |
| Q2 keyset | 0.07 ms | 0.07 ms | **flat**: cost depends on page size, not depth |
| Q2 OFFSET, deepest page | 8.7 ms | 145 ms | ~17×: OFFSET reads and discards every skipped row |
| Q4 with trigram index | 0.4 ms | 3.8 ms | ~10× (more matching rows) |
| Q4 without | 48 ms | 258 ms | ~5× (parallel workers absorb some of it) |

**Takeaway:** the gap between indexed and unindexed queries *grows* with the table. At 140k rows a missing index costs a few milliseconds, which is easy to miss. At 2M it's the difference between an instant page and a sluggish one.

## Case study: the SQL injection rule

**Symptom:** at 140k events the rule took ~2 s, while every other rule took ~10 ms.

**Diagnosis (`EXPLAIN ANALYZE`):** Postgres used the trigram index, but the Bitmap Index Scan returned **all 140,425 rows**. The regex alternation has branches like `('|%27)` that contain no 3-character literal, so the index can't narrow anything down. The regex then ran on every row (~15 µs each).

**First attempt:** prefilter on `?`, quote, or `;`. In a plain `AND`, the planner ran the regex *first*, because it rates both checks as equally cheap. Wrapping the check in `CASE WHEN prefilter THEN regex ELSE false END` forced the order. That measured 15× faster, but the measurement was wrong: the benchmark used a parallel plan. **The rule itself can't run in parallel, because its CTE contains an `INSERT`, and Postgres never parallelizes data-modifying queries.** Measured single-threaded, the real speedup was only ~5×.

**Final fix:** every branch of the regex requires one of: a quote, `%27`, `union`, `sleep`, `information_schema`, `drop`, `benchmark`. Checking for those tokens can never drop a real match, and only 25 of 140k rows pass it.

| Dataset | Before | After |
|---|---|---|
| 140k events | 1,979 ms | 188 ms |
| 2.1M events | **29,975 ms** (the API's statement timeout is 30 s) | 2,839 ms |

**Lesson:** measure the code the way it actually runs (here: single-threaded). Without that, the first fix would have been reported as 3× better than it really was.

**Remaining cost:** the prefilter still reads every row (~1.3 µs each). The next step would be to flag suspicious paths **at ingest time** (in Python) and keep a partial index on the flag, making detection O(matches) instead of O(rows). Uploads already only rescan their own time window, so this full-table cost only applies to **Run all rules now**.

## Bulk loading

| Dataset | Lines | Parse + `COPY` time | Rate |
|---|---|---|---|
| Demo (scale 1) | 141k | 5.6 s | ~25k lines/s |
| Scale 15 | 2.1M | 93.5 s | ~22.5k lines/s |

Most of that time is Python regex parsing, not Postgres. `COPY` streams rows over the wire instead of sending 2.1M individual `INSERT`s. Re-running all 7 rules over the full 2.1M events: 3.2 s total (2.9 s of it the SQL-injection rule; every other rule takes under 0.35 s).

## Bugs found by testing at scale

Loading 15× more data surfaced a **correctness** bug, not just slowness: the longer demo scan (~29 min) crossed six fixed 5-minute windows and produced **6 alerts** for one attack. The rule was rewritten with gaps-and-islands, like brute force and password spray, and now raises 1 alert.
