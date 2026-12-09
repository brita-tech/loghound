-- Brings an existing database up to date with db/init/01_schema.sql and
-- db/init/03_detections.sql (fresh databases get this from the init scripts).
--
--   docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d loghound' < db/migrations/002_honeypot_file_events.sql
--   docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d loghound' < db/init/03_detections.sql
--
-- Cowrie logs "a bot wrote a file in the fake shell" with the same eventid as a
-- real download. Those now become 'file_write' instead of 'file_download', and
-- SCP/SFTP uploads become 'file_upload'.
BEGIN;
ALTER TABLE events DROP CONSTRAINT events_event_type_check;
ALTER TABLE events ADD CONSTRAINT events_event_type_check CHECK (event_type IN
    ('auth_success', 'auth_failure', 'invalid_user', 'http_request',
     'honeypot_login', 'shell_command', 'file_download',
     'connection', 'ssh_client',
     'file_write', 'file_upload'));

-- events loaded before this change: a "download" without a URL was a file write
-- (regex, not raw::jsonb: raw may be clipped to MAX_FIELD_LEN and not parse)
UPDATE events SET event_type = 'file_write', command = substring(raw FROM '"destfile":"([^"]*)"')
WHERE event_type = 'file_download' AND command IS NULL;
COMMIT;
