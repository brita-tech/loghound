# Performance notes

Run the benchmarks yourself:

```bash
docker compose exec -T db psql -U loghound_owner -d loghound < db/benchmarks.sql
```

## Baseline: demo dataset (140,425 events)

| # | Query | Plan without index | Time | Plan with index | Time |
|---|---|---|---|---|---|
| Q1 | One IP's timeline | Parallel Seq Scan | 9.1 ms | Bitmap Index Scan `idx_events_ip_time` | 0.15 ms |
| Q2 | Events page 2001 | OFFSET: Index Only Scan, 100,050 rows read | 8.7 ms | Keyset: Index Only Scan, 50 rows read | 0.07 ms |
| Q3 | Web scanning aggregation | - | - | Index Only Scan on partial index (5,279 rows) | 1.7 ms |
| Q4 | `ILIKE '%wp-login%'` | Seq Scan | 48 ms | Bitmap Index Scan on trigram GIN | 0.4 ms |
| Q5 | SQL injection regex | - | - | Bitmap Index Scan returns all 140,425 rows, then rechecks each one | **2,060 ms** |

Bulk load: 140k web log lines parsed and loaded with `COPY` in about 5.5 s, including Python parsing.

## At scale: TODO (Exercise 2)

Seed about 2M events and re-run every benchmark. Fill in this table with your own measurements:

| # | Query | Without index | With index | Speedup |
|---|---|---|---|---|
| Q1 | | | | |
| Q2 | | | | |
| Q4 | | | | |
| Q5 (before your fix) | | | | |
| Q5 (after your fix) | | | | |
| Seed load time | | | | |
