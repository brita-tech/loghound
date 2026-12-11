#!/bin/bash
# =============================================================================
# Least-privilege database roles.
#   loghound_app      - what the API connects as. Can read/write data, cannot
#                       change schema, cannot delete events or audit records.
#   loghound_readonly - for BI tools / ad-hoc analysis. SELECT only.
# The superuser (POSTGRES_USER) is only used for migrations.
# =============================================================================
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_pw="$APP_DB_PASSWORD" -v ro_pw="${READONLY_DB_PASSWORD:-$APP_DB_PASSWORD}" <<'EOSQL'
CREATE ROLE loghound_app      LOGIN PASSWORD :'app_pw';
CREATE ROLE loghound_readonly LOGIN PASSWORD :'ro_pw';

GRANT CONNECT ON DATABASE loghound TO loghound_app, loghound_readonly;
GRANT USAGE ON SCHEMA public TO loghound_app, loghound_readonly;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- read-only role
GRANT SELECT ON ALL TABLES IN SCHEMA public TO loghound_readonly;

-- app role: explicit, minimal grants
GRANT SELECT ON ALL TABLES IN SCHEMA public TO loghound_app;
GRANT INSERT                 ON events, ingest_batches, alerts, alert_notes, audit_log TO loghound_app;
GRANT UPDATE                 ON alerts, detection_rules, ingest_batches                TO loghound_app;
GRANT INSERT, UPDATE         ON app_users, ip_reputation, malware_samples              TO loghound_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO loghound_app;
GRANT EXECUTE ON FUNCTION refresh_ip_risk(), refresh_sessions() TO loghound_app;
-- note: no DELETE on events or audit_log, no DDL anywhere
EOSQL
