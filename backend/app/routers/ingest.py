import io
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile

from ..config import settings
from ..db import audit, pool, transaction
from ..ingest import ingest_lines
from ..security import get_current_user

router = APIRouter(prefix="/api/ingest", tags=["ingest"])


@router.post("")
def upload(
    file: UploadFile = File(...),
    source_type: Literal["ssh", "web", "honeypot"] = Form(...),
    # classic syslog timestamps have no year; this is the year of the FIRST line
    start_year: int | None = Form(None, ge=1990, le=2100),
    user: dict = Depends(get_current_user),
):
    limit = settings.max_upload_mb * 1024 * 1024
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File too large (max {settings.max_upload_mb} MB)")
    if b"\x00" in data[:4096]:
        raise HTTPException(415, "That looks like a binary file, not a text log")

    lines = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="replace")
    with transaction(user_id=user["id"]) as conn:
        result = ingest_lines(conn, source_type=source_type, filename=file.filename or "upload.log",
                              lines=lines, user_id=user["id"], start_year=start_year)
        audit(conn, user["id"], "ingest.upload", f"batch:{result['batch_id']}",
              {"filename": file.filename, "parsed": result["parsed"], "new_alerts": result["new_alerts"]})
    return result


@router.get("/batches")
def batches(_user: dict = Depends(get_current_user)):
    with pool.connection() as conn:
        return conn.execute(
            """SELECT b.id, b.filename, s.source_type, b.line_count, b.parsed_count, b.created_at,
                      u.username AS uploaded_by
               FROM ingest_batches b
               JOIN log_sources s ON s.id = b.source_id
               LEFT JOIN app_users u ON u.id = b.uploaded_by
               ORDER BY b.created_at DESC LIMIT 50"""
        ).fetchall()
