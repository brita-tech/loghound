"""Event explorer with dynamic filters, keyset pagination, and CSV export.

Keyset ("seek") pagination: instead of OFFSET 100000 (which makes Postgres read
and throw away 100k rows), the client sends the (event_time, id) of the last row
it saw and we ask for rows strictly before it. That uses idx_events_time and
stays fast on page 1 or page 10,000.
"""
import csv
import io
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_network
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from psycopg import sql
from psycopg.rows import tuple_row

from ..db import audit, pool, transaction
from ..security import get_current_user

router = APIRouter(prefix="/api/events", tags=["events"])

EventType = Literal["auth_success", "auth_failure", "invalid_user", "http_request",
                    "honeypot_login", "shell_command", "file_download",
                    "connection", "ssh_client", "file_write", "file_upload"]
EXPORT_MAX_ROWS = 500_000
EXPORT_COLUMNS = ["id", "event_time", "event_type", "src_ip", "username",
                  "http_method", "http_path", "http_status", "bytes_sent", "user_agent"]


@dataclass
class EventFilters:
    """Shared by the list and export endpoints (FastAPI fills it from query params)."""
    ip: str | None = Query(None, description="IP or CIDR, e.g. 185.220.0.0/16")
    username: str | None = Query(None, max_length=64)
    event_type: EventType | None = None
    status_min: int | None = Query(None, ge=100, le=599)
    path: str | None = Query(None, max_length=200, description="substring of the request path")
    start: datetime | None = None
    end: datetime | None = None

    def to_sql(self) -> tuple[list[sql.Composable], list]:
        where: list[sql.Composable] = []
        params: list = []
        if self.ip:
            try:
                network = ip_network(self.ip, strict=False)   # validates input before it reaches SQL
            except ValueError:
                raise HTTPException(422, "ip must be an IP address or CIDR range")
            where.append(sql.SQL("src_ip <<= %s::cidr"))
            params.append(str(network))
        if self.username:
            where.append(sql.SQL("username = %s"))
            params.append(self.username)
        if self.event_type:
            where.append(sql.SQL("event_type = %s"))
            params.append(self.event_type)
        if self.status_min:
            where.append(sql.SQL("http_status >= %s"))
            params.append(self.status_min)
        if self.path:
            # escape LIKE wildcards so user input is matched literally
            escaped = self.path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append(sql.SQL("http_path ILIKE %s"))
            params.append(f"%{escaped}%")
        if self.start:
            where.append(sql.SQL("event_time >= %s"))
            params.append(self.start)
        if self.end:
            where.append(sql.SQL("event_time < %s"))
            params.append(self.end)
        return where, params


def _where(clauses: list[sql.Composable]) -> sql.Composable:
    return sql.SQL("WHERE ") + sql.SQL(" AND ").join(clauses) if clauses else sql.SQL("")


@router.get("")
def list_events(
    filters: EventFilters = Depends(),
    before_time: datetime | None = None,
    before_id: int | None = None,
    limit: int = Query(50, ge=1, le=200),
    _user: dict = Depends(get_current_user),
):
    where, params = filters.to_sql()
    if before_time is not None and before_id is not None:
        where.append(sql.SQL("(event_time, id) < (%s, %s)"))   # row-value comparison
        params.extend([before_time, before_id])

    query = sql.SQL("""
        SELECT id, event_time, event_type, host(src_ip) AS src_ip, username,
               http_method, http_path, http_status, bytes_sent, user_agent, raw, command, password
        FROM events
        {where}
        ORDER BY event_time DESC, id DESC
        LIMIT %s
    """).format(where=_where(where))
    params.append(limit + 1)  # fetch one extra row to know if there's another page

    with pool.connection() as conn:
        rows = conn.execute(query, params).fetchall()

    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = ({"before_time": rows[-1]["event_time"], "before_id": rows[-1]["id"]}
                   if has_more and rows else None)
    return {"items": rows, "next_cursor": next_cursor}


def csv_safe(value) -> str:
    """Neutralize CSV/formula injection.

    Log fields are attacker-controlled. A user agent like =HYPERLINK(...) would
    run as a formula when an analyst opens the export in Excel, so any cell
    starting with a formula character gets a leading apostrophe.
    """
    if value is None:
        return ""
    text = value.isoformat() if isinstance(value, datetime) else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/export.csv")
def export_csv(filters: EventFilters = Depends(), user: dict = Depends(get_current_user)):
    """Stream matching events as CSV without loading them all into memory.

    A server-side (named) cursor fetches 2,000 rows at a time, and each batch is
    written to the response as it arrives - memory use stays flat whether the
    export is 10 rows or 500,000.
    """
    where, params = filters.to_sql()
    query = sql.SQL("""
        SELECT id, event_time, event_type, host(src_ip), username,
               http_method, http_path, http_status, bytes_sent, user_agent
        FROM events {where}
        ORDER BY event_time DESC, id DESC
        LIMIT %s
    """).format(where=_where(where))
    params.append(EXPORT_MAX_ROWS)

    with transaction(user_id=user["id"]) as conn:
        audit(conn, user["id"], "events.exported", None,
              {k: str(v) for k, v in vars(filters).items() if v is not None})

    def rows() -> Iterator[str]:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(EXPORT_COLUMNS)
        with pool.connection() as conn, conn.transaction():
            with conn.cursor(name="events_export", row_factory=tuple_row) as cur:
                cur.itersize = 2000
                cur.execute(query, params)
                while batch := cur.fetchmany(2000):
                    writer.writerows([csv_safe(v) for v in row] for row in batch)
                    yield buf.getvalue()
                    buf.seek(0)
                    buf.truncate()
        yield buf.getvalue()

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return StreamingResponse(rows(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="loghound-events-{stamp}.csv"'})
