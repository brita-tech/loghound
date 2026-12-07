# Database schema (ER diagram)

GitHub renders this diagram automatically. Source of truth: [`db/init/01_schema.sql`](../db/init/01_schema.sql).

```mermaid
erDiagram
    log_sources ||--o{ ingest_batches : "receives"
    log_sources ||--o{ events : "produces"
    ingest_batches ||--o{ events : "contains (ON DELETE CASCADE)"
    app_users |o--o{ ingest_batches : "uploaded"
    detection_rules ||--o{ alerts : "raises"
    app_users |o--o{ alerts : "assigned to"
    alerts ||--o{ alert_notes : "has (ON DELETE CASCADE)"
    app_users ||--o{ alert_notes : "writes"
    app_users |o--o{ audit_log : "performed"

    log_sources {
        serial id PK
        text name UK
        text source_type "ssh | web"
    }
    ingest_batches {
        serial id PK
        int source_id FK
        int uploaded_by FK "nullable (seed script)"
        text filename
        int line_count "CHECK >= parsed_count"
        int parsed_count
    }
    events {
        bigserial id PK
        int batch_id FK
        int source_id FK
        timestamptz event_time
        text event_type "auth_success | auth_failure | invalid_user | http_request"
        inet src_ip
        text username
        text http_method
        text http_path "trigram GIN index"
        smallint http_status "required iff http_request"
        int bytes_sent
        text user_agent
        text raw
    }
    detection_rules {
        serial id PK
        text slug UK
        text severity "low | medium | high | critical"
        text mitre_technique
        text function_name UK "detect_* PL/pgSQL function"
        boolean enabled
        timestamptz last_run_at
    }
    alerts {
        bigserial id PK
        int rule_id FK
        text dedupe_key UK "makes detection idempotent"
        inet src_ip
        text username
        timestamptz first_seen
        timestamptz last_seen "CHECK >= first_seen"
        int event_count
        jsonb details "rule-specific evidence"
        text status "open | investigating | resolved | false_positive"
        int assigned_to FK
    }
    alert_notes {
        bigserial id PK
        bigint alert_id FK
        int author_id FK
        text body "1-5000 chars"
    }
    app_users {
        serial id PK
        text username UK
        text password_hash "bcrypt"
        text role "admin | analyst"
    }
    audit_log {
        bigserial id PK
        int user_id FK
        text action
        text target
        jsonb details
        timestamptz created_at "append-only (trigger)"
    }
    ip_geo {
        cidr network PK "GiST index for ip <<= network"
        char country_code
        text city
        numeric latitude
        numeric longitude
    }
```

`ip_geo` has no foreign key on purpose. Events are matched to it by **longest-prefix match** (`src_ip <<= network ORDER BY masklen(network) DESC`), not by equality, which is why it's looked up through the `geo_lookup()` function.

## Derived objects

| Object | Type | Purpose |
|---|---|---|
| `v_alerts` | view | alerts + rule name/severity/MITRE + assignee username |
| `mv_ip_risk` | materialized view | per-IP counts and a 0-100 risk score, refreshed `CONCURRENTLY` after each upload |
| `detect_*()` | PL/pgSQL functions | one per detection rule |
| `run_detections()` | PL/pgSQL function | runs every enabled rule in order and records timing |
| `alerts_touch` | trigger | maintains `updated_at` and audits status changes |
| `audit_immutable` | trigger | rejects UPDATE/DELETE on `audit_log` |
