from ipaddress import ip_address
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg import sql
from pydantic import BaseModel, Field

from .. import threat_intel
from ..db import audit, pool, transaction
from ..security import get_current_user

router = APIRouter(prefix="/api/alerts", tags=["alerts"])

Status = Literal["open", "investigating", "resolved", "false_positive"]
Severity = Literal["low", "medium", "high", "critical"]

SORTS = {
    "newest":   sql.SQL("first_seen DESC, id DESC"),
    "severity": sql.SQL("severity_rank DESC, first_seen DESC, id DESC"),
    "events":   sql.SQL("event_count DESC, id DESC"),
}


@router.get("")
def list_alerts(
    status: Status | None = None,
    severity: Severity | None = None,
    rule: str | None = Query(None, max_length=64),
    ip: str | None = Query(None, max_length=64),
    sort: Literal["newest", "severity", "events"] = "severity",
    page: int = Query(1, ge=1, le=10_000),
    page_size: int = Query(25, ge=1, le=100),
    _user: dict = Depends(get_current_user),
):
    where, params = [], []
    if status:
        where.append(sql.SQL("status = %s")); params.append(status)
    if severity:
        where.append(sql.SQL("severity = %s")); params.append(severity)
    if rule:
        where.append(sql.SQL("rule_slug = %s")); params.append(rule)
    if ip:
        try:
            ip = str(ip_address(ip))
        except ValueError:
            raise HTTPException(422, "ip must be an IP address")
        # matches single-IP alerts AND network campaigns that contain this IP
        where.append(sql.SQL("%s::inet <<= src_network")); params.append(ip)

    # count(*) OVER () returns the total match count alongside each row,
    # so we get the page AND the total in one round trip.
    query = sql.SQL("""
        SELECT id, status, host(src_ip) AS src_ip, src_network::text AS src_network, is_network,
               (details->>'attacking_ips')::int AS ip_count,
               username, first_seen, last_seen, event_count,
               rule_slug, rule_name, severity, mitre_technique, assigned_to,
               count(*) OVER () AS total
        FROM v_alerts
        {where}
        ORDER BY {order}
        LIMIT %s OFFSET %s
    """).format(
        where=sql.SQL("WHERE ") + sql.SQL(" AND ").join(where) if where else sql.SQL(""),
        order=SORTS[sort],   # whitelisted, never raw user input
    )
    params += [page_size, (page - 1) * page_size]
    with pool.connection() as conn:
        rows = conn.execute(query, params).fetchall()
    total = rows[0]["total"] if rows else 0
    for r in rows:
        r.pop("total")
    return {"items": rows, "total": total, "page": page, "page_size": page_size}


@router.get("/{alert_id}")
def get_alert(alert_id: int, _user: dict = Depends(get_current_user)):
    with pool.connection() as conn:
        alert = conn.execute(
            """SELECT a.*, host(a.src_ip) AS src_ip, r.description AS rule_description
               FROM v_alerts a JOIN detection_rules r ON r.id = a.rule_id
               WHERE a.id = %s""",
            (alert_id,),
        ).fetchone()
        if alert is None:
            raise HTTPException(404, "Alert not found")

        # The raw evidence: this IP's (or user's) events around the alert window.
        events = conn.execute(
            """SELECT id, event_time, event_type, host(src_ip) AS src_ip, username,
                      http_method, http_path, http_status, raw
               FROM events
               WHERE (src_ip <<= %(net)s::cidr OR (%(net)s IS NULL AND username = %(user)s))
                 AND event_time BETWEEN %(start)s - interval '5 minutes' AND %(end)s + interval '5 minutes'
               ORDER BY event_time
               LIMIT 300""",
            {"net": alert["src_network"], "user": alert["username"],
             "start": alert["first_seen"], "end": alert["last_seen"]},
        ).fetchall()

        # For impossible travel, the evidence is the user's logins, not one IP.
        if alert["rule_slug"] == "impossible_travel":
            events = conn.execute(
                """SELECT id, event_time, event_type, host(src_ip) AS src_ip, username,
                          http_method, http_path, http_status, raw
                   FROM events
                   WHERE username = %s AND event_type = 'auth_success'
                     AND event_time BETWEEN %s - interval '6 hours' AND %s + interval '6 hours'
                   ORDER BY event_time""",
                (alert["username"], alert["first_seen"], alert["last_seen"]),
            ).fetchall()

        notes = conn.execute(
            """SELECT n.id, n.body, n.created_at, u.username AS author
               FROM alert_notes n JOIN app_users u ON u.id = n.author_id
               WHERE n.alert_id = %s ORDER BY n.created_at""",
            (alert_id,),
        ).fetchall()
        history = conn.execute(
            """SELECT l.action, l.details, l.created_at, u.username AS actor
               FROM audit_log l LEFT JOIN app_users u ON u.id = l.user_id
               WHERE l.target = %s ORDER BY l.created_at""",
            (f"alert:{alert_id}",),
        ).fetchall()
        related = conn.execute(
            """SELECT id, rule_name, severity, status, first_seen
               FROM v_alerts
               WHERE src_network && %s::cidr AND id <> %s     -- overlapping networks
               ORDER BY first_seen DESC LIMIT 10""",
            (alert["src_network"], alert_id),
        ).fetchall() if alert["src_ip"] else []

        intel = (threat_intel.get_cached(conn, alert["src_ip"])
                 if alert["src_ip"] and threat_intel.is_public(alert["src_ip"]) else None)

    return {"alert": alert, "events": events, "notes": notes, "history": history, "related": related,
            "intel": intel,
            "ip_private": (not threat_intel.is_public(alert["src_ip"])) if alert["src_ip"] else None}


class BulkPatch(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=200)   # bounded so one request can't touch everything
    status: Status


@router.patch("")
def bulk_update(body: BulkPatch, user: dict = Depends(get_current_user)):
    """Set the status of many alerts in ONE statement (= ANY(array)), one transaction."""
    with transaction(user_id=user["id"]) as conn:
        rows = conn.execute(
            """UPDATE alerts SET status = %s
               WHERE id = ANY(%s) AND status <> %s
               RETURNING id""",
            (body.status, body.ids, body.status),
        ).fetchall()
        updated = sorted(r["id"] for r in rows)
        # the alerts_touch trigger already logged each status change; this
        # records the bulk action itself
        audit(conn, user["id"], "alert.bulk_status", None,
              {"status": body.status, "count": len(updated), "ids": updated})
    return {"updated": updated}


class AlertPatch(BaseModel):
    status: Status | None = None
    assigned_to: str | None = Field(None, max_length=64)   # username, or "" to unassign


@router.patch("/{alert_id}")
def update_alert(alert_id: int, body: AlertPatch, user: dict = Depends(get_current_user)):
    if body.status is None and body.assigned_to is None:
        raise HTTPException(422, "Nothing to update")
    with transaction(user_id=user["id"]) as conn:
        # SELECT ... FOR UPDATE locks the row so two analysts can't race each other
        current = conn.execute("SELECT id, assigned_to FROM alerts WHERE id = %s FOR UPDATE",
                               (alert_id,)).fetchone()
        if current is None:
            raise HTTPException(404, "Alert not found")
        if body.status is not None:
            # the status-change audit entry is written by the alerts_touch trigger
            conn.execute("UPDATE alerts SET status = %s WHERE id = %s", (body.status, alert_id))
        if body.assigned_to is not None:
            assignee_id = None
            if body.assigned_to:
                row = conn.execute("SELECT id FROM app_users WHERE username = %s",
                                   (body.assigned_to,)).fetchone()
                if row is None:
                    raise HTTPException(422, "Unknown user")
                assignee_id = row["id"]
            conn.execute("UPDATE alerts SET assigned_to = %s WHERE id = %s", (assignee_id, alert_id))
            audit(conn, user["id"], "alert.assigned", f"alert:{alert_id}",
                  {"to": body.assigned_to or None})
    return get_alert(alert_id, user)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


@router.post("/{alert_id}/notes", status_code=201)
def add_note(alert_id: int, note: NoteIn, user: dict = Depends(get_current_user)):
    with transaction(user_id=user["id"]) as conn:
        if conn.execute("SELECT 1 FROM alerts WHERE id = %s", (alert_id,)).fetchone() is None:
            raise HTTPException(404, "Alert not found")
        row = conn.execute(
            """INSERT INTO alert_notes (alert_id, author_id, body) VALUES (%s, %s, %s)
               RETURNING id, body, created_at""",
            (alert_id, user["id"], note.body.strip()),
        ).fetchone()
        audit(conn, user["id"], "alert.note_added", f"alert:{alert_id}")
    return {**row, "author": user["username"]}
