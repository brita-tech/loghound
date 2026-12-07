-- =============================================================================
-- Index benchmarks: run these yourself and record the numbers in
-- docs/PERFORMANCE.md (see Exercise 2 in docs/EXERCISES.md).
--
--   docker compose exec -T db psql -U loghound_owner -d loghound < db/benchmarks.sql
--
-- Trick used below: DROP INDEX inside a transaction, measure, then ROLLBACK.
-- The index comes back instantly and nothing is permanently changed.
-- (Run as the owner role; the app role can't drop indexes - least privilege!)
-- =============================================================================
\timing on
ANALYZE events;

\echo '=== Q1: one IP''s timeline (WITH idx_events_ip_time) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT event_time, event_type FROM events
WHERE src_ip = '185.220.101.47' ORDER BY event_time;

BEGIN;
DROP INDEX idx_events_ip_time;
DROP INDEX idx_events_http_errors;   -- also covers src_ip, so drop it too for a fair test
\echo '=== Q1: one IP''s timeline (WITHOUT index) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT event_time, event_type FROM events
WHERE src_ip = '185.220.101.47' ORDER BY event_time;
ROLLBACK;

-- Grab the cursor for "page 2001" up front (the API client would already have it).
SELECT event_time AS cur_t, id AS cur_id FROM events
ORDER BY event_time DESC, id DESC OFFSET 100000 LIMIT 1 \gset

\echo '=== Q2: page 2001 of 50 events using a keyset cursor ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT id, event_time FROM events
WHERE (event_time, id) < (:'cur_t'::timestamptz, :cur_id)
ORDER BY event_time DESC, id DESC LIMIT 50;

\echo '=== Q2b: the same page using OFFSET (what keyset pagination avoids) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT id, event_time FROM events
ORDER BY event_time DESC, id DESC OFFSET 100000 LIMIT 50;

-- The deeper the page, the worse OFFSET gets; keyset stays constant.
-- (Needs >= 2M events: python -m scripts.seed --scale 15)
SELECT event_time AS deep_t, id AS deep_id FROM events
ORDER BY event_time DESC, id DESC OFFSET 2000000 LIMIT 1 \gset

\echo '=== Q2c: page 40,001 (2M rows deep) using OFFSET ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT id, event_time FROM events
ORDER BY event_time DESC, id DESC OFFSET 2000000 LIMIT 50;

\echo '=== Q2d: page 40,001 using a keyset cursor ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT id, event_time FROM events
WHERE (event_time, id) < (:'deep_t'::timestamptz, :deep_id)
ORDER BY event_time DESC, id DESC LIMIT 50;

\echo '=== Q3: web scanning rule (partial index on 404s) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT src_ip, date_bin('5 minutes', event_time, TIMESTAMPTZ '2000-01-01'), count(*)
FROM events WHERE http_status = 404
GROUP BY 1, 2 HAVING count(*) >= 30;

\echo '=== Q4: path substring search (trigram GIN index) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT count(*) FROM events WHERE http_path ILIKE '%wp-login%';

BEGIN;
DROP INDEX idx_events_path_trgm;
\echo '=== Q4: path substring search (WITHOUT trigram index) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT count(*) FROM events WHERE http_path ILIKE '%wp-login%';
ROLLBACK;

-- Detection rules contain an INSERT, and Postgres never parallelizes
-- data-modifying queries, so measure Q5 single-threaded to match reality.
SET max_parallel_workers_per_gather = 0;

\echo '=== Q5a: SQL injection regex, ORIGINAL version (regex on every row) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT count(*) FROM events
WHERE event_type = 'http_request'
  AND http_path ~* $re$(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|('|%27)(\s|\+|%20)*or(\s|\+|%20)+[^&]*=|sleep(\s|%20)*\(|information_schema|(;|%3b)(\s|\+|%20)*drop(\s|\+|%20)+table|benchmark\()$re$;

\echo '=== Q5b: SQL injection regex, FIXED version (keyword prefilter forced first with CASE) ==='
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT count(*) FROM events
WHERE event_type = 'http_request'
  AND CASE WHEN strpos(http_path, '''') > 0 OR strpos(http_path, '%27') > 0
             OR http_path ILIKE ANY (ARRAY['%union%', '%sleep%', '%information_schema%', '%drop%', '%benchmark%'])
           THEN http_path ~* $re$(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|('|%27)(\s|\+|%20)*or(\s|\+|%20)+[^&]*=|sleep(\s|%20)*\(|information_schema|(;|%3b)(\s|\+|%20)*drop(\s|\+|%20)+table|benchmark\()$re$
           ELSE false END;
