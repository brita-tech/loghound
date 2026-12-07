from ipaddress import ip_address

from fastapi import APIRouter, Depends, HTTPException, Query

from .. import threat_intel
from ..db import audit, pool, transaction
from ..security import get_current_user, require_admin

router = APIRouter(prefix="/api/intel", tags=["threat intel"])


@router.get("/status")
def intel_status(_user: dict = Depends(get_current_user)):
    with pool.connection() as conn:
        return threat_intel.status(conn)


@router.get("/{ip}")
def get_reputation(ip: str, refresh: bool = Query(False), user: dict = Depends(get_current_user)):
    """Cached reputation for an IP. refresh=true looks it up if missing or stale."""
    try:
        ip = str(ip_address(ip))
    except ValueError:
        raise HTTPException(422, "Not a valid IP address")
    if not threat_intel.is_public(ip):
        return {"ip": ip, "private": True}

    with transaction(user_id=user["id"]) as conn:
        if not refresh:
            return threat_intel.get_cached(conn, ip) or {"ip": ip, "cached": False}
        try:
            rep = threat_intel.lookup(conn, ip)
        except threat_intel.IntelUnavailable as e:
            raise HTTPException(503, str(e))
        except Exception:
            raise HTTPException(502, "Threat intel lookup failed")
        conn.execute("SELECT refresh_ip_risk()")
        audit(conn, user["id"], "intel.lookup", f"ip:{ip}")
        return rep


@router.post("/enrich")
def enrich(limit: int = Query(25, ge=1, le=100), admin: dict = Depends(require_admin)):
    """Look up the top alert IPs that have no (fresh) intel yet. Admin only: spends API quota."""
    if not threat_intel.is_configured():
        raise HTTPException(503, "Threat intel is off: set ABUSEIPDB_API_KEY in .env")
    with transaction(user_id=admin["id"]) as conn:
        result = threat_intel.enrich_alert_ips(conn, limit)
        audit(conn, admin["id"], "intel.enrich", None,
              {"checked": len(result["checked"]), "errors": len(result["errors"])})
    return result
