from fastapi import APIRouter, Depends

from ..db import pool
from ..security import get_current_user

router = APIRouter(prefix="/api/stats", tags=["stats"], dependencies=[Depends(get_current_user)])

KPI_SQL = """
SELECT
    (SELECT count(*) FROM events)                                                AS total_events,
    (SELECT count(*) FROM mv_ip_risk)                                            AS unique_ips,
    (SELECT count(*) FROM alerts WHERE status IN ('open', 'investigating'))      AS open_alerts,
    (SELECT count(*) FROM v_alerts
      WHERE severity = 'critical' AND status IN ('open', 'investigating'))       AS critical_open,
    (SELECT count(*) FROM mv_ip_risk WHERE risk_score >= 50)                     AS high_risk_ips,
    (SELECT count(*) FROM ip_reputation WHERE abuse_confidence >= 75)            AS known_bad_ips,
    -- real SSH servers only: honeypot logins are a different thing, and its
    -- commands/connections are not login attempts at all. NULL = no SSH logs loaded.
    (SELECT round(100.0 * count(*) FILTER (WHERE e.event_type <> 'auth_success')
                  / NULLIF(count(*), 0), 1)
       FROM events e JOIN log_sources s ON s.id = e.source_id
      WHERE s.source_type = 'ssh'
        AND e.event_type IN ('auth_success', 'auth_failure', 'invalid_user'))  AS auth_failure_pct,
    (SELECT max(event_time) FROM events)                                         AS latest_event
"""

# Hourly activity for the 7 days before the newest event. generate_series fills
# in hours with zero events so the chart has no gaps.
TIMELINE_SQL = """
WITH bounds AS (
    SELECT date_trunc('hour', max(event_time)) AS hi FROM events
), hours AS (
    SELECT generate_series(hi - interval '167 hours', hi, interval '1 hour') AS hour FROM bounds
), agg AS (
    SELECT date_trunc('hour', e.event_time) AS hour,
           count(*) FILTER (WHERE e.event_type = 'auth_success')                    AS auth_success,
           count(*) FILTER (WHERE e.event_type IN ('auth_failure', 'invalid_user')) AS auth_failure,
           count(*) FILTER (WHERE e.event_type = 'honeypot_login')                  AS honeypot_logins,
           count(*) FILTER (WHERE e.event_type = 'http_request')                    AS http_requests,
           count(*) FILTER (WHERE e.http_status >= 400)                             AS http_errors
    FROM events e, bounds b
    WHERE e.event_time >= b.hi - interval '167 hours'
    GROUP BY 1
)
SELECT h.hour,
       COALESCE(a.auth_success, 0)  AS auth_success,
       COALESCE(a.auth_failure, 0)  AS auth_failure,
       COALESCE(a.honeypot_logins, 0) AS honeypot_logins,
       COALESCE(a.http_requests, 0) AS http_requests,
       COALESCE(a.http_errors, 0)   AS http_errors,
       (SELECT count(*) FROM alerts al
         WHERE al.first_seen >= h.hour AND al.first_seen < h.hour + interval '1 hour') AS alerts
FROM hours h
LEFT JOIN agg a USING (hour)
ORDER BY h.hour
"""

SEVERITY_SQL = """
SELECT s.severity, count(a.id) AS count
FROM (VALUES ('critical', 4), ('high', 3), ('medium', 2), ('low', 1)) AS s(severity, rank)
LEFT JOIN v_alerts a ON a.severity = s.severity AND a.status IN ('open', 'investigating')   -- scored per alert
GROUP BY s.severity, s.rank
ORDER BY s.rank DESC
"""

BY_RULE_SQL = """
SELECT r.slug, r.name, r.mitre_technique, r.severity, count(a.id) AS count
FROM detection_rules r
LEFT JOIN alerts a ON a.rule_id = r.id
GROUP BY r.id
ORDER BY count DESC, r.id
"""

TOP_IPS_SQL = """
SELECT host(m.src_ip) AS ip, m.risk_score, m.total_events, m.auth_failures, m.http_404s,
       m.alert_count, m.abuse_confidence, g.city, g.country_code
FROM mv_ip_risk m
LEFT JOIN LATERAL geo_lookup(m.src_ip) g ON true
ORDER BY m.risk_score DESC, m.alert_count DESC, m.total_events DESC
LIMIT 8
"""

# Which countries attacks come from: alert IPs joined to GeoIP, ranked.
COUNTRIES_SQL = """
SELECT COALESCE(g.country_code, '??') AS country_code, g.city,
       count(DISTINCT a.id) AS alerts, count(DISTINCT a.src_ip) AS ips,
       RANK() OVER (ORDER BY count(DISTINCT a.id) DESC) AS rank
FROM alerts a
LEFT JOIN LATERAL geo_lookup(a.src_ip) g ON true
WHERE a.src_ip IS NOT NULL
GROUP BY 1, 2
ORDER BY alerts DESC
LIMIT 10
"""

RECENT_ALERTS_SQL = """
SELECT id, rule_name, severity, host(src_ip) AS src_ip, username, status, first_seen
FROM v_alerts
ORDER BY first_seen DESC
LIMIT 6
"""


@router.get("/overview")
def overview():
    with pool.connection() as conn:
        return {
            "kpis": conn.execute(KPI_SQL).fetchone(),
            "timeline": conn.execute(TIMELINE_SQL).fetchall(),
            "by_severity": conn.execute(SEVERITY_SQL).fetchall(),
            "by_rule": conn.execute(BY_RULE_SQL).fetchall(),
            "top_ips": conn.execute(TOP_IPS_SQL).fetchall(),
            "countries": conn.execute(COUNTRIES_SQL).fetchall(),
            "recent_alerts": conn.execute(RECENT_ALERTS_SQL).fetchall(),
        }
