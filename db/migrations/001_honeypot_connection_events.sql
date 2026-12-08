-- Brings an existing database up to date with db/init/01_schema.sql
-- (fresh databases already get this from the init scripts).
--
--   docker compose exec -T db psql -U loghound -d loghound < db/migrations/001_honeypot_connection_events.sql
--
-- Adds two honeypot event types: 'connection' (a bot connected to the fake SSH
-- server) and 'ssh_client' (the SSH software it announced, stored in user_agent).
BEGIN;
ALTER TABLE events DROP CONSTRAINT events_event_type_check;
ALTER TABLE events ADD CONSTRAINT events_event_type_check CHECK (event_type IN
    ('auth_success', 'auth_failure', 'invalid_user', 'http_request',
     'honeypot_login', 'shell_command', 'file_download',
     'connection', 'ssh_client'));
COMMIT;
