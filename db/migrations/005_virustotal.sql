-- Brings an existing database up to date (fresh databases get this from the init scripts).
--
--   docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d loghound' < db/migrations/005_virustotal.sql
--   docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d loghound' < db/init/03_detections.sql
--
-- VirusTotal verdicts for captured samples (backend/app/virustotal.py).
BEGIN;
ALTER TABLE malware_samples
    ADD COLUMN IF NOT EXISTS vt_checked_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS vt_found      BOOLEAN,
    ADD COLUMN IF NOT EXISTS vt_malicious  SMALLINT CHECK (vt_malicious >= 0),
    ADD COLUMN IF NOT EXISTS vt_total      SMALLINT CHECK (vt_total >= 0),
    ADD COLUMN IF NOT EXISTS vt_label      TEXT,
    ADD COLUMN IF NOT EXISTS vt_raw        JSONB;
COMMIT;
