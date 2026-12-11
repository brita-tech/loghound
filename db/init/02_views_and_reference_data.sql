-- =============================================================================
-- Views, materialized views, helper functions, and reference data
-- =============================================================================

-- Great-circle distance in km between two lat/lon points (haversine formula).
CREATE FUNCTION haversine_km(lat1 float8, lon1 float8, lat2 float8, lon2 float8)
RETURNS float8 LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT 2 * 6371 * asin(sqrt(
        power(sin(radians(lat2 - lat1) / 2), 2) +
        cos(radians(lat1)) * cos(radians(lat2)) * power(sin(radians(lon2 - lon1) / 2), 2)
    ))
$$;

-- Most specific GeoIP match for an address (longest-prefix match).
-- Falls back to the country from threat intel (AbuseIPDB) when the GeoIP table
-- has no entry - country only, so city/lat/lon are NULL and distance-based
-- rules (impossible travel) skip it, while country-based rules still work.
CREATE FUNCTION geo_lookup(p_ip inet)
RETURNS TABLE (country_code char(2), city text, latitude float8, longitude float8)
LANGUAGE sql STABLE AS $$
    (SELECT g.country_code, g.city, g.latitude::float8, g.longitude::float8
     FROM ip_geo g
     WHERE p_ip <<= g.network
     ORDER BY masklen(g.network) DESC
     LIMIT 1)
    UNION ALL
    (SELECT r.country_code, NULL::text, NULL::float8, NULL::float8
     FROM ip_reputation r
     WHERE r.ip = p_ip AND r.country_code IS NOT NULL)
    LIMIT 1
$$;

-- Alerts joined with their rule + assignee: what the Alerts page reads.
-- Severity is scored per alert, not fixed per rule: the detection function
-- stores a base severity from what the attack did (size, real accounts
-- targeted), and threat intel raises it one level at read time when other
-- organisations report the IP as known-bad - so enrichment that happens
-- after detection still counts, with no re-scoring job.
CREATE FUNCTION severity_rank(s text) RETURNS int LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE s WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END
$$;
CREATE FUNCTION severity_of_rank(n int) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT (ARRAY['low', 'medium', 'high', 'critical'])[LEAST(GREATEST(n, 1), 4)]
$$;

CREATE VIEW v_alerts AS
WITH scored AS (
    SELECT a.*, r.slug, r.name, r.mitre_technique, r.severity AS rule_severity,
           severity_rank(COALESCE(a.severity, r.severity))
             + CASE WHEN rep.abuse_confidence >= 75 THEN 1 ELSE 0 END AS rank_now,
           COALESCE(rep.abuse_confidence >= 75, false) AS intel_boosted
    FROM alerts a
    JOIN detection_rules r ON r.id = a.rule_id
    LEFT JOIN ip_reputation rep ON rep.ip = a.src_ip
)
SELECT s.id, s.status, s.src_ip, s.username, s.first_seen, s.last_seen,
       s.event_count, s.details, s.created_at, s.updated_at,
       s.rule_id, s.slug AS rule_slug, s.name AS rule_name,
       severity_of_rank(s.rank_now) AS severity, s.mitre_technique,
       LEAST(s.rank_now, 4) AS severity_rank,
       u.username AS assigned_to,
       s.src_network,
       masklen(s.src_network) < CASE WHEN family(s.src_network) = 4 THEN 32 ELSE 128 END AS is_network,
       COALESCE(s.severity, s.rule_severity) AS base_severity,
       s.intel_boosted,
       s.details->>'severity_reason' AS severity_reason
FROM scored s
LEFT JOIN app_users u ON u.id = s.assigned_to;

-- Per-IP risk profile. Materialized because it aggregates the whole events
-- table; refreshed CONCURRENTLY after each ingest so readers never block.
CREATE MATERIALIZED VIEW mv_ip_risk AS
WITH ev AS (
    SELECT src_ip,
           count(*)                                                    AS total_events,
           count(*) FILTER (WHERE event_type IN ('auth_failure', 'invalid_user')) AS auth_failures,
           count(*) FILTER (WHERE event_type = 'auth_success')         AS auth_successes,
           count(*) FILTER (WHERE http_status = 404)                   AS http_404s,
           count(DISTINCT username)                                    AS distinct_users,
           min(event_time)                                             AS first_seen,
           max(event_time)                                             AS last_seen
    FROM events
    GROUP BY src_ip
), al AS (
    -- an alert counts against every IP inside its network (src_ip <<= src_network),
    -- so all 10 addresses of a /24 campaign share its alert
    SELECT ev.src_ip, count(*) AS alert_count, max(a.severity_rank) AS max_severity_rank
    FROM ev
    JOIN v_alerts a ON ev.src_ip <<= a.src_network
    GROUP BY ev.src_ip
)
SELECT ev.*,
       COALESCE(al.alert_count, 0)       AS alert_count,
       COALESCE(al.max_severity_rank, 0) AS max_severity_rank,
       rep.abuse_confidence,
       -- simple, explainable score from 0-100
       LEAST(100, ROUND(
             COALESCE(al.max_severity_rank, 0) * 15
           + LEAST(25, ev.auth_failures / 4.0)
           + LEAST(15, ev.http_404s / 10.0)
           + CASE WHEN ev.auth_successes > 0 AND ev.auth_failures > 20 THEN 15 ELSE 0 END
           -- outside threat intel: other organisations have reported this IP
           + COALESCE(rep.abuse_confidence, 0) / 5.0
       ))::int AS risk_score
FROM ev
LEFT JOIN al USING (src_ip)
LEFT JOIN ip_reputation rep ON rep.ip = ev.src_ip;

CREATE UNIQUE INDEX idx_mv_ip_risk_ip ON mv_ip_risk (src_ip);   -- required for CONCURRENTLY
CREATE INDEX idx_mv_ip_risk_score     ON mv_ip_risk (risk_score DESC);

-- The app's DB role does not own the view, so refresh goes through a
-- SECURITY DEFINER function with a pinned search_path (prevents hijacking).
CREATE FUNCTION refresh_ip_risk() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY mv_ip_risk;
END $$;
REVOKE ALL ON FUNCTION refresh_ip_risk() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- One row per honeypot session (one connection): who, how, how far they got.
-- Pre-aggregated because the Sessions page lists thousands of them a day and
-- grouping every honeypot event on each request would get slower every day.
-- Refreshed at ingest and when sample metadata arrives (the malware flag).
-- ---------------------------------------------------------------------------
CREATE MATERIALIZED VIEW mv_sessions AS
WITH ev AS (
    SELECT session_id, src_ip, event_time, event_type, username, password, user_agent, raw
    FROM events
    WHERE session_id IS NOT NULL
), malware AS (
    -- a session "dropped malware" if any file it brought in is an executable
    SELECT ev.session_id
    FROM ev
    JOIN malware_samples m ON m.sha256 = substring(ev.raw FROM '"shasum":\s*"([0-9a-f]{64})"')
    WHERE ev.event_type IN ('file_download', 'file_upload', 'file_write') AND m.kind = 'executable'
    GROUP BY ev.session_id
)
SELECT ev.session_id,
       min(ev.src_ip)                                                           AS src_ip,
       min(ev.event_time)                                                       AS started_at,
       max(ev.event_time)                                                       AS last_event_at,
       max(substring(ev.raw FROM '"protocol":\s*"(\w+)"'))
           FILTER (WHERE ev.event_type = 'connection')                          AS protocol,
       max(ev.user_agent) FILTER (WHERE ev.event_type = 'ssh_client')           AS client,
       count(*) FILTER (WHERE ev.event_type = 'auth_failure')                   AS failed_logins,
       (array_agg(ev.username ORDER BY ev.event_time)
           FILTER (WHERE ev.event_type = 'honeypot_login'))[1]                  AS login_username,
       (array_agg(ev.password ORDER BY ev.event_time)
           FILTER (WHERE ev.event_type = 'honeypot_login'))[1]                  AS login_password,
       count(*) FILTER (WHERE ev.event_type = 'shell_command')                  AS commands,
       count(*) FILTER (WHERE ev.event_type IN ('file_download', 'file_upload', 'file_write')) AS files,
       (mw.session_id IS NOT NULL)                                              AS malware
FROM ev
LEFT JOIN malware mw USING (session_id)
GROUP BY ev.session_id, mw.session_id;

CREATE UNIQUE INDEX idx_mv_sessions_id      ON mv_sessions (session_id);     -- required for CONCURRENTLY
CREATE INDEX idx_mv_sessions_started        ON mv_sessions (started_at DESC, session_id DESC);
CREATE INDEX idx_mv_sessions_ip             ON mv_sessions USING gist (src_ip inet_ops);

CREATE FUNCTION refresh_sessions() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY mv_sessions;
END $$;
REVOKE ALL ON FUNCTION refresh_sessions() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Reference data
-- ---------------------------------------------------------------------------
INSERT INTO log_sources (name, source_type) VALUES
    ('auth-server-01',  'ssh'),
    ('web-frontend-01', 'web'),
    ('honeypot-01',     'honeypot');

-- Sample GeoIP table. These ranges are illustrative for the demo dataset, not
-- an authoritative mapping. Swap in MaxMind GeoLite2 for real use.
INSERT INTO ip_geo (network, country_code, city, latitude, longitude) VALUES
    ('10.0.0.0/8',      'US', 'Atlanta (internal)', 33.74900, -84.38800),
    ('24.50.0.0/16',    'US', 'Atlanta',            33.74900, -84.38800),
    ('66.30.0.0/16',    'US', 'New York',           40.71280, -74.00600),
    ('71.90.0.0/16',    'US', 'Buffalo',            42.88640, -78.87840),
    ('98.40.0.0/16',    'US', 'San Francisco',      37.77490,-122.41940),
    ('81.2.0.0/16',     'GB', 'London',             51.50740,  -0.12780),
    ('85.140.0.0/16',   'RU', 'Moscow',             55.75580,  37.61730),
    ('103.20.0.0/16',   'SG', 'Singapore',           1.35210, 103.81980),
    ('177.10.0.0/16',   'BR', 'Sao Paulo',         -23.55050, -46.63330),
    ('185.220.0.0/16',  'DE', 'Frankfurt',          50.11090,   8.68210),
    ('45.95.0.0/16',    'NL', 'Amsterdam',          52.36760,   4.90410),
    ('116.30.0.0/16',   'CN', 'Shenzhen',           22.54310, 114.05790);

INSERT INTO detection_rules (slug, name, description, severity, mitre_technique, function_name) VALUES
    ('ssh_brute_force', 'SSH brute force',
     'Bursts of 10+ failed SSH logins from one IP (under 60 seconds apart), grouped into one alert per campaign while the attacker keeps returning within 24 hours.',
     'high', 'T1110.001', 'detect_ssh_brute_force'),
    ('password_spray', 'Password spraying',
     'One IP failed to log in as 5+ different usernames with few tries each (sprays end after a 5-minute pause), grouped into one alert per campaign while it keeps returning within 24 hours.',
     'high', 'T1110.003', 'detect_password_spray'),
    ('compromise_after_brute_force', 'Successful login after brute force',
     'An IP that triggered a brute-force alert logged in successfully within 30 minutes.',
     'critical', 'T1078', 'detect_compromise_after_brute_force'),
    ('impossible_travel', 'Impossible travel',
     'The same user logged in from two locations that are too far apart to travel between in the time elapsed (> 900 km/h).',
     'medium', 'T1078', 'detect_impossible_travel'),
    ('web_scanning', 'Web directory scanning',
     'A burst of 30+ HTTP 404 responses to one IP, averaging 6+ per minute with no pause over 60 seconds (content discovery / forced browsing).',
     'medium', 'T1595.003', 'detect_web_scanning'),
    ('sql_injection_attempt', 'SQL injection attempt',
     'Request paths containing SQL injection payloads such as UNION SELECT, '' OR 1=1, or SLEEP().',
     'high', 'T1190', 'detect_sql_injection'),
    ('new_country_login', 'First login from a new country',
     'A user with 5+ previous logins signed in successfully from a country they have never logged in from before.',
     'medium', 'T1078', 'detect_new_country_login'),
    ('malware_download', 'Malware download attempt',
     'A bot that got into the honeypot''s fake shell tried to download a file (wget, curl, tftp...) - usually malware to install.',
     'high', 'T1105', 'detect_malware_download');
