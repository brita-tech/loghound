from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..db import audit, pool, transaction
from ..ingest import run_detections
from ..security import get_current_user, require_admin

router = APIRouter(prefix="/api/rules", tags=["rules"])


@router.get("")
def list_rules(_user: dict = Depends(get_current_user)):
    with pool.connection() as conn:
        return conn.execute(
            """SELECT r.id, r.slug, r.name, r.description, r.severity, r.mitre_technique,
                      r.enabled, r.last_run_at, r.last_run_ms,
                      count(a.id)                                                    AS total_alerts,
                      count(a.id) FILTER (WHERE a.status IN ('open', 'investigating')) AS open_alerts,
                      count(a.id) FILTER (WHERE a.status = 'false_positive')         AS false_positives,
                      -- precision: of the alerts analysts have closed, how many were real?
                      round(100.0 * count(a.id) FILTER (WHERE a.status = 'resolved')
                            / NULLIF(count(a.id) FILTER (WHERE a.status IN ('resolved', 'false_positive')), 0))
                                                                                     AS precision_pct
               FROM detection_rules r
               LEFT JOIN alerts a ON a.rule_id = r.id
               GROUP BY r.id
               ORDER BY r.id"""
        ).fetchall()


@router.get("/{rule_id}/sql")
def rule_sql(rule_id: int, _user: dict = Depends(get_current_user)):
    """Return the actual SQL source of the rule's function, straight from the catalog."""
    with pool.connection() as conn:
        row = conn.execute(
            """SELECT pg_get_functiondef(to_regprocedure(function_name || '(timestamptz)')) AS source
               FROM detection_rules WHERE id = %s""",
            (rule_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Rule not found")
    return row


class RulePatch(BaseModel):
    enabled: bool


@router.patch("/{rule_id}")
def toggle_rule(rule_id: int, body: RulePatch, user: dict = Depends(require_admin)):
    with transaction(user_id=user["id"]) as conn:
        row = conn.execute("UPDATE detection_rules SET enabled = %s WHERE id = %s RETURNING slug",
                           (body.enabled, rule_id)).fetchone()
        if row is None:
            raise HTTPException(404, "Rule not found")
        audit(conn, user["id"], "rule.enabled" if body.enabled else "rule.disabled", f"rule:{row['slug']}")
    return {"id": rule_id, "enabled": body.enabled}


@router.post("/run")
def run_all(user: dict = Depends(require_admin)):
    """Re-run every enabled rule over ALL events (idempotent thanks to dedupe keys)."""
    with transaction(user_id=user["id"]) as conn:
        results = run_detections(conn)
        audit(conn, user["id"], "detections.run", None,
              {"new_alerts": sum(r["new_alerts"] for r in results)})
    return results
