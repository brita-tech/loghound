from fastapi import APIRouter, Depends, Query

from ..db import pool
from ..security import get_current_user, require_admin

router = APIRouter(prefix="/api", tags=["admin"])


@router.get("/users")
def users(_user: dict = Depends(get_current_user)):
    """Usernames for the 'assign to' dropdown (no hashes, ever)."""
    with pool.connection() as conn:
        return conn.execute("SELECT id, username, role FROM app_users ORDER BY username").fetchall()


@router.get("/audit")
def audit_log(limit: int = Query(100, ge=1, le=500), _admin: dict = Depends(require_admin)):
    with pool.connection() as conn:
        return conn.execute(
            """SELECT l.id, l.action, l.target, l.details, l.created_at, u.username AS actor
               FROM audit_log l LEFT JOIN app_users u ON u.id = l.user_id
               ORDER BY l.created_at DESC, l.id DESC LIMIT %s""",
            (limit,),
        ).fetchall()
