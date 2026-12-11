-- =============================================================================
-- Detection rules, one PL/pgSQL function per rule.
--
-- Every rule:
--   * scans only events newer than p_since (incremental detection)
--   * is idempotent: re-running it never duplicates alerts (dedupe_key + UPSERT)
--   * returns how many NEW alerts it created
-- =============================================================================

-- ---------------------------------------------------------------------------
-- T1110.001 SSH brute force: "gaps and islands", applied TWICE.
--
--   1. events -> bursts:    a new burst starts after a 60s pause in failures;
--                           a burst of 10+ failures is brute force.
--   2. bursts -> campaigns: an IP's bursts belong to one campaign while it
--                           keeps coming back within 24 hours.
-- One alert per CAMPAIGN, not per burst. On the real Loghub data, per-burst
-- alerting raised 571 alerts for 186 IPs (31 for a single IP) - an analyst
-- would drown. Simply widening the burst gap didn't help (still 31 at a
-- 1-hour gap): attackers return session after session over days.
-- Incremental runs look back 7 days so ongoing campaigns keep their key.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_ssh_brute_force(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule int := (SELECT id FROM detection_rules WHERE slug = 'ssh_brute_force');
    v_new  int;
BEGIN
    WITH real_accounts AS (                       -- usernames that have ever logged in successfully
        SELECT DISTINCT username FROM events WHERE event_type = 'auth_success' AND username IS NOT NULL
    ), failures AS (
        SELECT src_ip, event_time, username,
               CASE WHEN event_time - LAG(event_time) OVER w <= interval '60 seconds'
                    THEN 0 ELSE 1 END AS starts_burst
        FROM events
        WHERE event_type IN ('auth_failure', 'invalid_user')
          AND event_time >= p_since - interval '7 days'
        WINDOW w AS (PARTITION BY src_ip ORDER BY event_time)
    ), numbered AS (
        SELECT *, SUM(starts_burst) OVER (PARTITION BY src_ip ORDER BY event_time
                                          ROWS UNBOUNDED PRECEDING) AS burst_id
        FROM failures
    ), bursts AS (                                   -- level 1: bursts (per IP)
        SELECT src_ip, burst_id, attack_network(src_ip) AS net,
               min(event_time) AS first_seen,
               max(event_time) AS last_seen,
               count(*)        AS attempts
        FROM numbered
        GROUP BY src_ip, burst_id
        HAVING count(*) >= 10
    ), burst_gaps AS (                               -- level 2: bursts -> campaigns (per /24)
        -- Grouped by NETWORK, not IP: attackers rotate addresses inside a
        -- subnet (5.188.10.156/.180/.182 in the real data). Bursts from
        -- different IPs overlap in time, so the gap is measured against the
        -- latest end seen so far in the network (a running max), not LAG().
        SELECT *,
               CASE WHEN first_seen - max(last_seen) OVER w <= interval '24 hours'
                    THEN 0 ELSE 1 END AS starts_campaign
        FROM bursts
        WINDOW w AS (PARTITION BY net ORDER BY first_seen
                     ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
    ), campaign_bursts AS (
        SELECT *, SUM(starts_campaign) OVER (PARTITION BY net ORDER BY first_seen
                                             ROWS UNBOUNDED PRECEDING) AS campaign_id
        FROM burst_gaps
    ), campaigns AS (
        SELECT cb.net, cb.campaign_id,
               min(cb.first_seen)        AS first_seen,
               max(cb.last_seen)         AS last_seen,
               count(*)                  AS bursts,
               sum(cb.attempts)          AS attempts,
               count(DISTINCT cb.src_ip) AS ip_count,
               max(cb.attempts / GREATEST(extract(epoch FROM cb.last_seen - cb.first_seen) / 60, 1))
                                         AS peak_per_minute
        FROM campaign_bursts cb
        GROUP BY cb.net, cb.campaign_id
        HAVING max(cb.last_seen) >= p_since           -- only campaigns touched by new data
    ), campaign_ips AS (                             -- attempts per IP inside each campaign
        SELECT net, campaign_id, src_ip, sum(attempts) AS attempts
        FROM campaign_bursts
        GROUP BY net, campaign_id, src_ip
    ), ip_lists AS (
        SELECT net, campaign_id,
               (array_agg(src_ip ORDER BY attempts DESC))[1]           AS top_ip,   -- the busiest address
               (array_agg(host(src_ip) ORDER BY attempts DESC))[1:20] AS ips
        FROM campaign_ips
        GROUP BY net, campaign_id
    ), campaign_users AS (
        -- one hash join of failures -> their burst -> its campaign. (A first version
        -- used a correlated subquery per campaign and took 9.4 s on the real data.)
        SELECT cb.net, cb.campaign_id,
               count(DISTINCT n.username)             AS distinct_users,
               (array_agg(DISTINCT n.username))[1:10] AS sample_users,
               count(DISTINCT ra.username)            AS real_accounts_targeted,
               (array_agg(DISTINCT ra.username) FILTER (WHERE ra.username IS NOT NULL))[1:10] AS real_accounts
        FROM campaign_bursts cb
        JOIN numbered n ON n.src_ip = cb.src_ip AND n.burst_id = cb.burst_id
        LEFT JOIN real_accounts ra ON ra.username = n.username
        GROUP BY cb.net, cb.campaign_id
    ), with_users AS (
        SELECT c.*, u.distinct_users, u.sample_users, u.real_accounts_targeted, u.real_accounts,
               l.top_ip, l.ips,
               -- severity from what the attack actually did (thresholds set from the real data:
               -- 165 campaigns < 100 attempts, 69 at 100-999, 23 at 1,000+)
               CASE WHEN u.real_accounts_targeted > 0 THEN 'high'
                    WHEN c.attempts >= 1000          THEN 'high'
                    WHEN c.attempts >= 100 OR c.bursts >= 3 THEN 'medium'
                    ELSE 'low' END AS severity,
               CASE WHEN u.real_accounts_targeted > 0 THEN 'Targeted real account(s) that have logged in before'
                    WHEN c.attempts >= 1000          THEN '1,000+ attempts'
                    WHEN c.attempts >= 100           THEN '100+ attempts'
                    WHEN c.bursts >= 3               THEN 'Persistent: 3+ bursts'
                    ELSE 'Fewer than 100 attempts against unknown accounts' END AS severity_reason
        FROM campaigns c
        JOIN campaign_users u USING (net, campaign_id)
        JOIN ip_lists l USING (net, campaign_id)
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, src_network, first_seen, last_seen, event_count, severity, details)
        SELECT v_rule,
               'ssh_brute_force:' || net || ':' || extract(epoch FROM first_seen)::bigint,
               top_ip,
               CASE WHEN ip_count > 1 THEN net END,   -- one IP: the trigger narrows it to /32
               first_seen, last_seen, attempts, severity,
               jsonb_build_object(
                   'attempts', attempts,
                   'bursts', bursts,
                   'attacking_ips', ip_count,
                   'ips', to_jsonb(ips),
                   'distinct_users', distinct_users,
                   'sample_users', to_jsonb(sample_users),
                   'real_accounts_targeted', to_jsonb(COALESCE(real_accounts, '{}')),
                   'peak_attempts_per_minute', round(peak_per_minute::numeric, 1),
                   'severity_reason', severity_reason)
        FROM with_users
        ON CONFLICT (dedupe_key) DO UPDATE
            SET src_ip = EXCLUDED.src_ip, src_network = EXCLUDED.src_network, severity = EXCLUDED.severity,
                last_seen = EXCLUDED.last_seen, event_count = EXCLUDED.event_count, details = EXCLUDED.details
            WHERE EXCLUDED.event_count > alerts.event_count
        RETURNING (xmax = 0) AS inserted          -- xmax = 0 => row was inserted, not updated
    )
    SELECT count(*) FILTER (WHERE inserted) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- T1110.003 Password spraying: many usernames, few attempts each.
--
-- Sprays are slow on purpose (to dodge brute-force rules), so fixed time
-- buckets cut one spray into several alerts. Instead this uses the same
-- gaps-and-islands technique as brute force, with a 5-minute gap: a spray
-- "island" continues as long as attempts keep coming within 5 minutes.
-- Then, like brute force, sprays from one IP are grouped into a campaign
-- while it keeps returning within 24 hours: one alert per campaign.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_password_spray(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule int := (SELECT id FROM detection_rules WHERE slug = 'password_spray');
    v_new  int;
BEGIN
    WITH real_accounts AS (
        SELECT DISTINCT username FROM events WHERE event_type = 'auth_success' AND username IS NOT NULL
    ), failures AS (
        SELECT src_ip, event_time, username,
               CASE WHEN event_time - LAG(event_time) OVER w <= interval '5 minutes'
                    THEN 0 ELSE 1 END AS starts_island
        FROM events
        WHERE event_type IN ('auth_failure', 'invalid_user')
          AND event_time >= p_since - interval '7 days'      -- see campaigns below
          AND username IS NOT NULL
        WINDOW w AS (PARTITION BY src_ip ORDER BY event_time)
    ), numbered AS (
        SELECT *, SUM(starts_island) OVER (PARTITION BY src_ip ORDER BY event_time
                                           ROWS UNBOUNDED PRECEDING) AS island_id
        FROM failures
    ), islands AS (                                  -- level 1: individual sprays (per IP)
        SELECT src_ip, island_id, attack_network(src_ip) AS net,
               min(event_time) AS first_seen,
               max(event_time) AS last_seen,
               count(*)        AS attempts
        FROM numbered
        GROUP BY src_ip, island_id
        HAVING count(DISTINCT username) >= 5
           AND count(*)::numeric / count(DISTINCT username) <= 3   -- few tries per user = spray, not brute force
    ), island_gaps AS (                              -- level 2: sprays -> campaigns (per /24)
        -- Same alert-fatigue fix as brute force: on the real data one IP ran
        -- 31 separate sprays over four weeks and got 31 alerts. Grouped by
        -- network (running max end, since sprays from sibling IPs overlap).
        SELECT *,
               CASE WHEN first_seen - max(last_seen) OVER w <= interval '24 hours'
                    THEN 0 ELSE 1 END AS starts_campaign
        FROM islands
        WINDOW w AS (PARTITION BY net ORDER BY first_seen
                     ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
    ), campaign_islands AS (
        SELECT *, SUM(starts_campaign) OVER (PARTITION BY net ORDER BY first_seen
                                             ROWS UNBOUNDED PRECEDING) AS campaign_id
        FROM island_gaps
    ), campaigns AS (
        SELECT ci.net, ci.campaign_id,
               min(ci.first_seen)        AS first_seen,
               max(ci.last_seen)         AS last_seen,
               count(*)                  AS sprays,
               sum(ci.attempts)          AS attempts,
               count(DISTINCT ci.src_ip) AS ip_count
        FROM campaign_islands ci
        GROUP BY ci.net, ci.campaign_id
        HAVING max(ci.last_seen) >= p_since           -- only campaigns touched by new data
    ), ip_lists AS (
        SELECT net, campaign_id,
               (array_agg(src_ip ORDER BY attempts DESC))[1]           AS top_ip,
               (array_agg(host(src_ip) ORDER BY attempts DESC))[1:20] AS ips
        FROM (SELECT net, campaign_id, src_ip, sum(attempts) AS attempts
              FROM campaign_islands GROUP BY net, campaign_id, src_ip) per_ip
        GROUP BY net, campaign_id
    ), campaign_users AS (                           -- one hash join, not a subquery per campaign
        SELECT ci.net, ci.campaign_id,
               count(DISTINCT n.username)             AS distinct_users,
               (array_agg(DISTINCT n.username))[1:25] AS usernames,
               count(DISTINCT ra.username)            AS real_accounts_targeted,
               (array_agg(DISTINCT ra.username) FILTER (WHERE ra.username IS NOT NULL))[1:10] AS real_accounts
        FROM campaign_islands ci
        JOIN numbered n ON n.src_ip = ci.src_ip AND n.island_id = ci.island_id
        LEFT JOIN real_accounts ra ON ra.username = n.username
        GROUP BY ci.net, ci.campaign_id
    ), scored AS (
        SELECT c.*, u.distinct_users, u.usernames, u.real_accounts_targeted, u.real_accounts, l.top_ip, l.ips,
               CASE WHEN u.real_accounts_targeted > 0 THEN 'high'
                    WHEN u.distinct_users >= 20 OR c.sprays >= 3 THEN 'medium'
                    ELSE 'low' END AS severity,
               CASE WHEN u.real_accounts_targeted > 0 THEN 'Targeted real account(s) that have logged in before'
                    WHEN u.distinct_users >= 20 THEN '20+ usernames tried'
                    WHEN c.sprays >= 3 THEN 'Persistent: 3+ sprays'
                    ELSE 'Small spray against unknown accounts' END AS severity_reason
        FROM campaigns c
        JOIN campaign_users u USING (net, campaign_id)
        JOIN ip_lists l USING (net, campaign_id)
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, src_network, first_seen, last_seen, event_count, severity, details)
        SELECT v_rule,
               'password_spray:' || net || ':' || extract(epoch FROM first_seen)::bigint,
               top_ip,
               CASE WHEN ip_count > 1 THEN net END,
               first_seen, last_seen, attempts, severity,
               jsonb_build_object('sprays', sprays,
                                  'attacking_ips', ip_count,
                                  'ips', to_jsonb(ips),
                                  'distinct_users', distinct_users,
                                  'usernames', to_jsonb(usernames),
                                  'real_accounts_targeted', to_jsonb(COALESCE(real_accounts, '{}')),
                                  'duration_minutes',
                                  round((extract(epoch FROM last_seen - first_seen) / 60)::numeric, 1),
                                  'severity_reason', severity_reason)
        FROM scored
        ON CONFLICT (dedupe_key) DO UPDATE
            SET src_ip = EXCLUDED.src_ip, src_network = EXCLUDED.src_network, severity = EXCLUDED.severity,
                last_seen = EXCLUDED.last_seen, event_count = EXCLUDED.event_count, details = EXCLUDED.details
            WHERE EXCLUDED.event_count > alerts.event_count
        RETURNING (xmax = 0) AS inserted
    )
    SELECT count(*) FILTER (WHERE inserted) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- T1078 Successful login after brute force: joins events back to alerts.
-- Must run after detect_ssh_brute_force (rules run in id order).
-- Matches a login from ANY address in the attacking network (src_ip <<=
-- src_network): brute-forcing from one IP and logging in from its neighbour
-- is still the same attacker.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_compromise_after_brute_force(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule  int := (SELECT id FROM detection_rules WHERE slug = 'compromise_after_brute_force');
    v_brute int := (SELECT id FROM detection_rules WHERE slug = 'ssh_brute_force');
    v_new   int;
BEGIN
    WITH hits AS (
        SELECT DISTINCT ON (a.id)                      -- first successful login per brute-force alert
               a.id AS brute_alert_id, e.src_ip AS login_ip, a.src_network, a.first_seen AS attack_started,
               a.event_count AS failed_attempts, e.username, e.event_time AS login_time, e.id AS event_id
        FROM alerts a
        JOIN events e
          ON e.src_ip <<= a.src_network
         AND e.event_type = 'auth_success'
         AND e.event_time BETWEEN a.first_seen AND a.last_seen + interval '30 minutes'
        WHERE a.rule_id = v_brute
          AND e.event_time >= p_since
        ORDER BY a.id, e.event_time
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, src_network, username, first_seen, last_seen, event_count, details)
        SELECT v_rule, 'compromise:' || brute_alert_id, login_ip, src_network, username,
               attack_started, login_time, failed_attempts + 1,
               jsonb_build_object('brute_force_alert_id', brute_alert_id,
                                  'login_ip', host(login_ip),
                                  'failed_attempts_before_success', failed_attempts,
                                  'success_event_id', event_id,
                                  'compromised_user', username)
        FROM hits
        ON CONFLICT (dedupe_key) DO NOTHING
        RETURNING 1
    )
    SELECT count(*) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- T1078 Impossible travel: LAG() over each user's logins + haversine distance.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_impossible_travel(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule int := (SELECT id FROM detection_rules WHERE slug = 'impossible_travel');
    v_new  int;
BEGIN
    WITH logins AS (
        SELECT e.username, e.src_ip, e.event_time, g.city, g.country_code, g.latitude, g.longitude
        FROM events e
        CROSS JOIN LATERAL geo_lookup(e.src_ip) g
        WHERE e.event_type = 'auth_success'
          AND e.username IS NOT NULL
          AND e.event_time >= p_since - interval '1 day'   -- include the previous login for context
    ), paired AS (
        SELECT *,
               LAG(src_ip)     OVER w AS prev_ip,
               LAG(event_time) OVER w AS prev_time,
               LAG(city)       OVER w AS prev_city,
               LAG(latitude)   OVER w AS prev_lat,
               LAG(longitude)  OVER w AS prev_lon
        FROM logins
        WINDOW w AS (PARTITION BY username ORDER BY event_time)
    ), scored AS (
        SELECT *,
               haversine_km(prev_lat, prev_lon, latitude, longitude)             AS distance_km,
               GREATEST(extract(epoch FROM event_time - prev_time) / 3600.0, 1 / 60.0) AS hours
        FROM paired
        WHERE prev_ip IS NOT NULL AND city <> prev_city AND event_time >= p_since
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, username, first_seen, last_seen, event_count, details)
        SELECT v_rule,
               'impossible_travel:' || username || ':' || extract(epoch FROM event_time)::bigint,
               src_ip, username, prev_time, event_time, 2,
               jsonb_build_object('from_city', prev_city, 'from_ip', host(prev_ip),
                                  'to_city', city, 'to_ip', host(src_ip),
                                  'distance_km', round(distance_km::numeric),
                                  'minutes_between', round((hours * 60)::numeric),
                                  'implied_speed_kmh', round((distance_km / hours)::numeric))
        FROM scored
        WHERE distance_km > 500 AND distance_km / hours > 900
        ON CONFLICT (dedupe_key) DO NOTHING
        RETURNING 1
    )
    SELECT count(*) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- T1595.003 Web directory scanning: bursts of 404s (uses the partial index).
--
-- Gaps-and-islands again: a scan "island" continues while 404s keep coming
-- less than 60s apart, so a 30-minute scan is ONE alert (fixed 5-minute
-- buckets split the 2M-event demo scan into 6). An island alerts at 30+
-- 404s averaging at least 6 per minute - the old "30 in 5 minutes" rate.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_web_scanning(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule int := (SELECT id FROM detection_rules WHERE slug = 'web_scanning');
    v_new  int;
BEGIN
    WITH not_found AS (
        SELECT src_ip, event_time, http_path, user_agent,
               CASE WHEN event_time - LAG(event_time) OVER w <= interval '60 seconds'
                    THEN 0 ELSE 1 END AS starts_island
        FROM events
        WHERE http_status = 404 AND event_time >= p_since
        WINDOW w AS (PARTITION BY src_ip ORDER BY event_time)
    ), numbered AS (
        SELECT *, SUM(starts_island) OVER (PARTITION BY src_ip ORDER BY event_time
                                           ROWS UNBOUNDED PRECEDING) AS island_id
        FROM not_found
    ), windows AS (
        SELECT src_ip,
               min(event_time) AS first_seen, max(event_time) AS last_seen,
               count(*) AS not_found,
               (array_agg(http_path ORDER BY event_time))[1:10] AS sample_paths,
               mode() WITHIN GROUP (ORDER BY user_agent) AS user_agent
        FROM numbered
        GROUP BY src_ip, island_id
        HAVING count(*) >= 30
           AND count(*) / GREATEST(extract(epoch FROM max(event_time) - min(event_time)) / 60, 1) >= 6
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, first_seen, last_seen, event_count, details)
        SELECT v_rule,
               'web_scanning:' || host(src_ip) || ':' || extract(epoch FROM first_seen)::bigint,
               src_ip, first_seen, last_seen, not_found,
               jsonb_build_object('not_found_count', not_found,
                                  'duration_minutes',
                                  round((extract(epoch FROM last_seen - first_seen) / 60)::numeric, 1),
                                  'sample_paths', to_jsonb(sample_paths),
                                  'user_agent', user_agent)
        FROM windows
        ON CONFLICT (dedupe_key) DO UPDATE
            SET last_seen = EXCLUDED.last_seen, event_count = EXCLUDED.event_count, details = EXCLUDED.details
            WHERE EXCLUDED.event_count > alerts.event_count
        RETURNING (xmax = 0) AS inserted
    )
    SELECT count(*) FILTER (WHERE inserted) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- T1190 SQL injection attempts: regex over (URL-decoded-ish) request paths.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_sql_injection(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule int := (SELECT id FROM detection_rules WHERE slug = 'sql_injection_attempt');
    v_new  int;
    -- space can arrive as ' ', '+', or '%20'; quote as ' or %27
    v_pattern text := $re$(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|('|%27)(\s|\+|%20)*or(\s|\+|%20)+[^&]*=|sleep(\s|%20)*\(|information_schema|(;|%3b)(\s|\+|%20)*drop(\s|\+|%20)+table|benchmark\()$re$;
BEGIN
    WITH hits AS (
        SELECT src_ip,
               date_trunc('hour', event_time) AS bucket,
               min(event_time) AS first_seen, max(event_time) AS last_seen,
               count(*) AS attempts,
               count(*) FILTER (WHERE http_status < 400) AS non_error_responses,
               (array_agg(http_path ORDER BY event_time))[1:5] AS sample_payloads
        FROM events
        WHERE event_type = 'http_request'
          AND event_time >= p_since
          -- PERFORMANCE: the regex costs ~15 us per row. Every branch of the
          -- pattern requires one of these tokens, so this cheap check can
          -- never drop a real match - it just skips the regex on the >99.9%
          -- of rows that contain none of them. CASE forces that order: in a
          -- plain AND the planner may run the regex first (it rates both as
          -- equally cheap). Single-threaded: 2,020 ms -> 189 ms on 140k events.
          AND CASE WHEN strpos(http_path, '''') > 0
                     OR strpos(http_path, '%27') > 0
                     OR http_path ILIKE ANY (ARRAY['%union%', '%sleep%', '%information_schema%',
                                                   '%drop%', '%benchmark%'])
                   THEN http_path ~* v_pattern
                   ELSE false
              END
        GROUP BY src_ip, bucket
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, first_seen, last_seen, event_count, details)
        SELECT v_rule,
               'sqli:' || host(src_ip) || ':' || extract(epoch FROM bucket)::bigint,
               src_ip, first_seen, last_seen, attempts,
               jsonb_build_object('attempts', attempts,
                                  'non_error_responses', non_error_responses,
                                  'sample_payloads', to_jsonb(sample_payloads))
        FROM hits
        ON CONFLICT (dedupe_key) DO UPDATE
            SET last_seen = EXCLUDED.last_seen, event_count = EXCLUDED.event_count, details = EXCLUDED.details
            WHERE EXCLUDED.event_count > alerts.event_count
        RETURNING (xmax = 0) AS inserted
    )
    SELECT count(*) FILTER (WHERE inserted) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- T1078 First login from a new country.
--
-- Two window functions over each user's login history:
--   * count(*) over all PRECEDING rows = how many logins came before this one
--     (we need a baseline - a user's first-ever login is not suspicious)
--   * row_number() per (user, country) = 1 on the first login from a country
-- Complements impossible travel: a trip to London 7 hours after leaving
-- Buffalo is physically possible, but still worth a look.
-- Note: this rule needs each user's full history, so it can't use p_since to
-- skip old rows - only to decide which NEW logins can raise an alert.
-- Successful logins are a tiny fraction of events, so this stays cheap.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_new_country_login(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule int := (SELECT id FROM detection_rules WHERE slug = 'new_country_login');
    v_new  int;
BEGIN
    WITH logins AS (
        SELECT e.id, e.username, e.src_ip, e.event_time, g.country_code, g.city
        FROM events e
        CROSS JOIN LATERAL geo_lookup(e.src_ip) g
        WHERE e.event_type = 'auth_success' AND e.username IS NOT NULL
    ), ranked AS (
        SELECT *,
               count(*)     OVER (PARTITION BY username ORDER BY event_time, id
                                  ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS prior_logins,
               row_number() OVER (PARTITION BY username, country_code ORDER BY event_time, id) AS nth_in_country
        FROM logins
    ), hits AS (
        SELECT r.*,
               (SELECT array_agg(DISTINCT p.country_code ORDER BY p.country_code)
                FROM logins p
                WHERE p.username = r.username AND p.event_time < r.event_time) AS known_countries
        FROM ranked r
        WHERE r.nth_in_country = 1
          AND r.prior_logins >= 5
          AND r.event_time >= p_since
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, username, first_seen, last_seen, event_count, details)
        SELECT v_rule,
               'new_country:' || username || ':' || country_code,   -- once per user per country, ever
               src_ip, username, event_time, event_time, 1,
               jsonb_build_object('country', country_code, 'city', city,
                                  'previous_countries', to_jsonb(known_countries),
                                  'previous_logins', prior_logins,
                                  'login_event_id', id)
        FROM hits
        ON CONFLICT (dedupe_key) DO NOTHING
        RETURNING 1
    )
    SELECT count(*) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- T1105 Ingress Tool Transfer: a bot in the honeypot's FAKE shell brought a
-- file onto the box - usually malware (a botnet client, a miner) to install.
--
-- Signals (one alert per IP per day; URLs, commands and samples kept as evidence):
--   * file_download / file_upload - Cowrie fetched a URL, or the bot pushed a
--     file over SCP/SFTP
--   * a download command typed (wget/curl/tftp/ftpget, often piped into sh)
--   * file_write of an EXECUTABLE - the "echo loader": bots on routers without
--     wget rebuild the binary with echo -e '\x7f\x45\x4c\x46...' > f, chunk by
--     chunk. A written file that is NOT an executable (the printf test script
--     bots use to spot honeypots) is not a signal.
--
-- Severity comes from WHAT was captured (malware_samples, synced from the
-- honeypot by file type) - not every download attempt is malware:
--   high   - an ELF executable was captured, or a script fetched from a URL (a loader)
--   medium - something came back but it isn't executable (e.g. bots "testing"
--            downloads against 1.1.1.1 get Cloudflare's web page)
--   low    - attempts only: every download failed, or only the command was seen
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_malware_download(p_since timestamptz DEFAULT '-infinity')
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
    v_rule int := (SELECT id FROM detection_rules WHERE slug = 'malware_download');
    v_new  int;
BEGIN
    WITH files AS (
        -- Cowrie names every captured file by its SHA-256; failed downloads have none
        SELECT e.src_ip, e.event_time, e.event_type, e.command,
               substring(e.raw FROM '"shasum":\s*"([0-9a-f]{64})"') AS sha256
        FROM events e
        WHERE e.event_time >= p_since
          AND e.event_type IN ('file_download', 'file_upload', 'file_write')
    ), hits AS (
        SELECT f.src_ip, f.event_time, f.event_type, f.command, f.sha256, s.kind, s.file_type,
               s.vt_label, s.vt_malicious, s.vt_total
        FROM files f
        LEFT JOIN malware_samples s ON s.sha256 = f.sha256
        WHERE f.event_type <> 'file_write' OR s.kind = 'executable'
        UNION ALL
        SELECT src_ip, event_time, event_type, command, NULL, NULL, NULL, NULL, NULL, NULL
        FROM events
        WHERE event_time >= p_since
          AND event_type = 'shell_command'
          AND command ~* $re$(^|[;&|`(\s])(wget|curl|tftp|ftpget|busybox\s+(wget|tftp))\s$re$
    ), daily AS (
        SELECT src_ip, date_trunc('day', event_time) AS day,
               min(event_time) AS first_seen, max(event_time) AS last_seen,
               count(*) AS attempts,
               count(*) FILTER (WHERE event_type IN ('file_download', 'file_upload')) AS files_fetched,
               count(DISTINCT sha256) FILTER (WHERE kind = 'executable') AS executables,  -- different files, not downloads
               count(*) FILTER (WHERE kind = 'script'
                                  AND event_type IN ('file_download', 'file_upload')) AS fetched_scripts,
               count(sha256) AS captured,
               (array_agg(DISTINCT command) FILTER (WHERE event_type = 'file_download'))[1:10] AS urls,
               (array_agg(DISTINCT command) FILTER (WHERE event_type = 'file_upload'))[1:10] AS uploads,
               (array_agg(DISTINCT left(command, 300)) FILTER (WHERE event_type = 'shell_command'))[1:10] AS commands,
               (array_agg(DISTINCT sha256 || '  ' || left(file_type, 60)
                    || COALESCE('  [VirusTotal: ' || vt_malicious || '/' || vt_total || ' engines'
                                || COALESCE(', ' || vt_label, '') || ']', ''))
                    FILTER (WHERE file_type IS NOT NULL))[1:10] AS samples,
               string_agg(DISTINCT vt_label, ', ') AS families   -- from VirusTotal, when known
        FROM hits
        GROUP BY src_ip, day
    ), graded AS (
        SELECT d.*,
               CASE WHEN executables > 0 OR fetched_scripts > 0 THEN 'high'
                    WHEN captured > 0                           THEN 'medium'
                    ELSE 'low' END AS severity,
               CASE WHEN executables > 0     THEN 'captured ' || executables || ' different executable file(s)'
                                         || COALESCE(' - VirusTotal: ' || families, '')
                    WHEN fetched_scripts > 0 THEN 'downloaded a script (malware loader)'
                    WHEN captured > 0        THEN 'downloaded files, none executable (likely a download test)'
                    ELSE 'download attempts only - nothing was captured' END AS severity_reason
        FROM daily d
    ), upserted AS (
        INSERT INTO alerts (rule_id, dedupe_key, src_ip, first_seen, last_seen, event_count, severity, details)
        SELECT v_rule,
               'malware_download:' || host(src_ip) || ':' || extract(epoch FROM day)::bigint,
               src_ip, first_seen, last_seen, attempts, severity,
               jsonb_build_object('files_fetched', files_fetched,
                                  'executables', executables,
                                  'urls', to_jsonb(COALESCE(urls, '{}')),
                                  'uploads', to_jsonb(COALESCE(uploads, '{}')),
                                  'commands', to_jsonb(COALESCE(commands, '{}')),
                                  'samples', to_jsonb(COALESCE(samples, '{}')),
                                  'families', families,
                                  'severity_reason', severity_reason)
        FROM graded
        -- re-grade when new evidence arrives, including sample metadata synced later
        ON CONFLICT (dedupe_key) DO UPDATE
            SET last_seen = EXCLUDED.last_seen, event_count = EXCLUDED.event_count,
                severity = EXCLUDED.severity, details = EXCLUDED.details
            WHERE (alerts.event_count, alerts.severity, alerts.details)
                  IS DISTINCT FROM (EXCLUDED.event_count, EXCLUDED.severity, EXCLUDED.details)
        RETURNING (xmax = 0) AS inserted
    )
    SELECT count(*) FILTER (WHERE inserted) INTO v_new FROM upserted;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------------
-- Run every enabled rule in id order and record timing.
-- function_name comes from a trusted table and is quoted with %I.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION run_detections(p_since timestamptz DEFAULT '-infinity')
RETURNS TABLE (rule_slug text, new_alerts int, duration_ms int)
LANGUAGE plpgsql AS $$
DECLARE
    r       record;
    v_start timestamptz;
    v_new   int;
BEGIN
    FOR r IN SELECT id, slug, function_name FROM detection_rules WHERE enabled ORDER BY id LOOP
        v_start := clock_timestamp();
        EXECUTE format('SELECT %I($1)', r.function_name) INTO v_new USING p_since;
        rule_slug   := r.slug;
        new_alerts  := v_new;
        duration_ms := (extract(epoch FROM clock_timestamp() - v_start) * 1000)::int;
        UPDATE detection_rules SET last_run_at = now(), last_run_ms = duration_ms WHERE id = r.id;
        RETURN NEXT;
    END LOOP;
END $$;
