-- =============================================================================
-- LogHound schema
-- Normalized (3NF) store for security events, detection rules, and alerts.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pg_trgm;   -- fast ILIKE / substring search on paths

-- ---------------------------------------------------------------------------
-- Users of the web app (analysts + admins). Passwords are bcrypt hashes.
-- ---------------------------------------------------------------------------
CREATE TABLE app_users (
    id            SERIAL PRIMARY KEY,
    username      TEXT        NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9_.-]{3,32}$'),
    password_hash TEXT        NOT NULL,
    role          TEXT        NOT NULL CHECK (role IN ('admin', 'analyst')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Where logs come from (a server, a load balancer, ...)
-- ---------------------------------------------------------------------------
CREATE TABLE log_sources (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    source_type TEXT NOT NULL CHECK (source_type IN ('ssh', 'web', 'honeypot')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per uploaded file / ingestion run.
CREATE TABLE ingest_batches (
    id           SERIAL PRIMARY KEY,
    source_id    INT  NOT NULL REFERENCES log_sources(id),
    filename     TEXT NOT NULL,
    uploaded_by  INT  REFERENCES app_users(id),
    line_count   INT  NOT NULL DEFAULT 0 CHECK (line_count >= 0),
    parsed_count INT  NOT NULL DEFAULT 0 CHECK (parsed_count >= 0),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (parsed_count <= line_count)
);

-- ---------------------------------------------------------------------------
-- Normalized security events. This is the big table (millions of rows).
-- ---------------------------------------------------------------------------
CREATE TABLE events (
    id          BIGSERIAL PRIMARY KEY,
    batch_id    INT         NOT NULL REFERENCES ingest_batches(id) ON DELETE CASCADE,
    source_id   INT         NOT NULL REFERENCES log_sources(id),
    event_time  TIMESTAMPTZ NOT NULL,
    event_type  TEXT        NOT NULL CHECK (event_type IN
                    ('auth_success', 'auth_failure', 'invalid_user', 'http_request',
                     -- honeypot only: a bot 'got in' to the FAKE shell, what it typed, what it fetched
                     'honeypot_login', 'shell_command', 'file_download',
                     -- honeypot only: a bare TCP connection, and the SSH client banner (in user_agent)
                     'connection', 'ssh_client',
                     -- honeypot only: a file the bot wrote in the fake shell (not a download),
                     -- and a file it pushed in over SCP/SFTP
                     'file_write', 'file_upload')),
    src_ip      INET        NOT NULL,
    username    TEXT,
    http_method TEXT,
    http_path   TEXT,
    http_status SMALLINT    CHECK (http_status BETWEEN 100 AND 599),
    bytes_sent  INT         CHECK (bytes_sent >= 0),
    user_agent  TEXT,
    command     TEXT,                    -- honeypot: command typed, or URL downloaded
    password    TEXT,                    -- honeypot: password the bot tried (attacker input, never real)
    session_id  TEXT,                    -- honeypot: Cowrie session id (one connection = one attack session)
    raw         TEXT        NOT NULL,
    -- web events must carry HTTP fields; auth events must not
    CHECK ((event_type = 'http_request') = (http_status IS NOT NULL))
);

-- Indexes chosen for the detection rules + the events explorer.
-- See docs/PERFORMANCE.md for EXPLAIN ANALYZE before/after.
CREATE INDEX idx_events_time          ON events (event_time DESC, id DESC);       -- keyset pagination
CREATE INDEX idx_events_ip_time       ON events (src_ip, event_time);             -- per-IP timelines
CREATE INDEX idx_events_type_time     ON events (event_type, event_time);         -- rule scans
CREATE INDEX idx_events_user_time     ON events (username, event_time) WHERE username IS NOT NULL;
CREATE INDEX idx_events_http_errors   ON events (src_ip, event_time) WHERE http_status = 404;  -- partial index
CREATE INDEX idx_events_path_trgm     ON events USING gin (http_path gin_trgm_ops);
CREATE INDEX idx_events_session       ON events (session_id, event_time) WHERE session_id IS NOT NULL;  -- session timelines

-- ---------------------------------------------------------------------------
-- Tiny GeoIP table (sample data) used by the impossible-travel rule.
-- ---------------------------------------------------------------------------
CREATE TABLE ip_geo (
    network      CIDR PRIMARY KEY,
    country_code CHAR(2)       NOT NULL,
    city         TEXT          NOT NULL,
    latitude     NUMERIC(8,5)  NOT NULL CHECK (latitude  BETWEEN -90  AND 90),
    longitude    NUMERIC(8,5)  NOT NULL CHECK (longitude BETWEEN -180 AND 180)
);
CREATE INDEX idx_ip_geo_network ON ip_geo USING gist (network inet_ops);  -- fast `ip <<= network`

-- ---------------------------------------------------------------------------
-- Detection rules: each rule is backed by a PL/pgSQL function (04_detections.sql)
-- ---------------------------------------------------------------------------
CREATE TABLE detection_rules (
    id              SERIAL PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    mitre_technique TEXT NOT NULL,          -- e.g. T1110.001
    function_name   TEXT NOT NULL UNIQUE,   -- detect_* function that implements it
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at     TIMESTAMPTZ,
    last_run_ms     INT
);

CREATE TABLE alerts (
    id          BIGSERIAL PRIMARY KEY,
    rule_id     INT         NOT NULL REFERENCES detection_rules(id),
    dedupe_key  TEXT        NOT NULL UNIQUE,     -- makes detections idempotent
    src_ip      INET,
    src_network CIDR,                            -- the attacking network; just src_ip/32 unless a rule groups a subnet
    username    TEXT,
    first_seen  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    event_count INT         NOT NULL CHECK (event_count > 0),
    details     JSONB       NOT NULL DEFAULT '{}',
    severity    TEXT        CHECK (severity IN ('low', 'medium', 'high', 'critical')),  -- NULL = the rule's default
    status      TEXT        NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    assigned_to INT         REFERENCES app_users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (last_seen >= first_seen),
    CHECK (src_ip IS NULL OR src_network IS NULL OR src_ip <<= src_network)
);
CREATE INDEX idx_alerts_status_created ON alerts (status, created_at DESC);
CREATE INDEX idx_alerts_ip             ON alerts (src_ip);
CREATE INDEX idx_alerts_network        ON alerts USING gist (src_network inet_ops);  -- "which alerts cover this IP?"
CREATE INDEX idx_alerts_rule           ON alerts (rule_id);

-- The network an attacker most likely controls: /24 for IPv4, /64 for IPv6.
-- (On the real data, 37 /24s had several attacking IPs - e.g. 10 addresses in
-- 218.65.30.0/24 made 35,589 attempts between them.)
CREATE FUNCTION attack_network(ip inet) RETURNS cidr
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT network(set_masklen(ip, CASE WHEN family(ip) = 4 THEN 24 ELSE 64 END))
$$;

-- Default an alert's network to its single IP.
CREATE FUNCTION trg_alerts_default_network() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.src_network IS NULL AND NEW.src_ip IS NOT NULL THEN
        NEW.src_network := set_masklen(NEW.src_ip::cidr, CASE WHEN family(NEW.src_ip) = 4 THEN 32 ELSE 128 END);
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER alerts_default_network BEFORE INSERT OR UPDATE OF src_ip, src_network ON alerts
FOR EACH ROW EXECUTE FUNCTION trg_alerts_default_network();

CREATE TABLE alert_notes (
    id         BIGSERIAL PRIMARY KEY,
    alert_id   BIGINT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    author_id  INT    NOT NULL REFERENCES app_users(id),
    body       TEXT   NOT NULL CHECK (length(body) BETWEEN 1 AND 5000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_alert_notes_alert ON alert_notes (alert_id, created_at);

-- ---------------------------------------------------------------------------
-- Append-only audit trail of who did what in the app.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_log (
    id         BIGSERIAL PRIMARY KEY,
    user_id    INT  REFERENCES app_users(id) ON DELETE SET NULL,
    action     TEXT NOT NULL,
    target     TEXT,
    details    JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_created ON audit_log (created_at DESC);

-- Trigger: keep alerts.updated_at current, and record every status change.
CREATE FUNCTION trg_alerts_touch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        INSERT INTO audit_log (user_id, action, target, details)
        VALUES (NULLIF(current_setting('loghound.user_id', true), '')::int,
                'alert.status_changed', 'alert:' || NEW.id,
                jsonb_build_object('from', OLD.status, 'to', NEW.status));
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER alerts_touch BEFORE UPDATE ON alerts
FOR EACH ROW EXECUTE FUNCTION trg_alerts_touch();

-- Trigger: the audit log is append-only, even for the app's own DB role.
CREATE FUNCTION trg_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;

CREATE TRIGGER audit_immutable BEFORE UPDATE OR DELETE ON audit_log
FOR EACH ROW EXECUTE FUNCTION trg_audit_immutable();

-- ---------------------------------------------------------------------------
-- Threat intelligence cache (AbuseIPDB). One row per IP, refreshed after a TTL,
-- so repeated views of the same attacker never spend API quota twice.
-- ---------------------------------------------------------------------------
CREATE TABLE ip_reputation (
    ip                 INET        PRIMARY KEY,
    source             TEXT        NOT NULL DEFAULT 'abuseipdb',
    abuse_confidence   SMALLINT    CHECK (abuse_confidence BETWEEN 0 AND 100),
    total_reports      INT         CHECK (total_reports >= 0),
    distinct_reporters INT         CHECK (distinct_reporters >= 0),
    country_code       CHAR(2),
    isp                TEXT,
    domain             TEXT,
    usage_type         TEXT,
    is_tor             BOOLEAN,
    last_reported_at   TIMESTAMPTZ,
    checked_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    raw                JSONB       NOT NULL DEFAULT '{}'
);
-- the daily API budget is counted from this table (survives restarts, works
-- across several API instances - unlike an in-memory counter)
CREATE INDEX idx_ip_reputation_checked ON ip_reputation (checked_at);

-- ---------------------------------------------------------------------------
-- Files the honeypot captured (Cowrie keeps every download, upload and file a
-- bot writes, named by SHA-256). Only METADATA is synced here - the samples
-- themselves never leave the honeypot. Cowrie's logs carry the hash but not
-- what the file is, and that decides whether an alert is real malware (an ELF
-- binary) or a probe (an HTML page from 1.1.1.1, a 26-byte test script).
-- ---------------------------------------------------------------------------
CREATE TABLE malware_samples (
    sha256      TEXT        PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes  BIGINT      NOT NULL CHECK (size_bytes >= 0),
    file_type   TEXT        NOT NULL,              -- `file -b` output, e.g. "ELF 32-bit LSB executable, ARM, ..."
    kind        TEXT        GENERATED ALWAYS AS (
                    CASE WHEN file_type LIKE 'ELF%' THEN 'executable'
                         WHEN file_type ~* 'script' THEN 'script'
                         ELSE 'other' END) STORED,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- VirusTotal verdict for the hash (only the hash is sent, never the file)
    vt_checked_at TIMESTAMPTZ,                  -- NULL = not looked up yet
    vt_found      BOOLEAN,                      -- false = VirusTotal has never seen this file
    vt_malicious  SMALLINT CHECK (vt_malicious >= 0),   -- engines that flag it
    vt_total      SMALLINT CHECK (vt_total >= 0),       -- engines that scanned it
    vt_label      TEXT,                         -- e.g. "trojan.mirai/gafgyt"
    vt_raw        JSONB
);
