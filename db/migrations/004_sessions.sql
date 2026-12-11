-- Brings an existing database up to date (fresh databases get this from the init scripts).
--
--   docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d loghound' < db/migrations/004_sessions.sql
--
-- Honeypot sessions: events.session_id (Cowrie's session id, backfilled from the
-- raw JSON of events already loaded) and the mv_sessions summary behind the
-- Sessions page.
BEGIN;
ALTER TABLE events ADD COLUMN IF NOT EXISTS session_id TEXT;

UPDATE events e SET session_id = substring(e.raw FROM '"session":\s*"([0-9a-f]+)"')
FROM log_sources s
WHERE s.id = e.source_id AND s.source_type = 'honeypot' AND e.session_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_events_session ON events (session_id, event_time) WHERE session_id IS NOT NULL;

CREATE MATERIALIZED VIEW mv_sessions AS
WITH ev AS (
    SELECT session_id, src_ip, event_time, event_type, username, password, user_agent, raw
    FROM events
    WHERE session_id IS NOT NULL
), malware AS (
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

CREATE UNIQUE INDEX idx_mv_sessions_id      ON mv_sessions (session_id);
CREATE INDEX idx_mv_sessions_started        ON mv_sessions (started_at DESC, session_id DESC);
CREATE INDEX idx_mv_sessions_ip             ON mv_sessions USING gist (src_ip inet_ops);

CREATE FUNCTION refresh_sessions() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY mv_sessions;
END $$;
REVOKE ALL ON FUNCTION refresh_sessions() FROM PUBLIC;

GRANT SELECT  ON mv_sessions TO loghound_app, loghound_readonly;
GRANT EXECUTE ON FUNCTION refresh_sessions() TO loghound_app;
COMMIT;
