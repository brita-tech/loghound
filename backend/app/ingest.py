"""Ingestion pipeline: parse -> bulk load with COPY -> detect -> refresh risk scores.

The whole upload runs in ONE transaction, so a failure halfway through leaves
no partial data behind (atomicity).
"""
from __future__ import annotations

import time
from collections.abc import Iterable
from datetime import timedelta

from psycopg import Connection

from .parsers import LineParser

COPY_SQL = """
COPY events (batch_id, source_id, event_time, event_type, src_ip, username,
             http_method, http_path, http_status, bytes_sent, user_agent, raw, command, password, session_id)
FROM STDIN
"""


def ingest_lines(conn: Connection, *, source_type: str, filename: str, lines: Iterable[str],
                 user_id: int | None, run_rules: bool = True, start_year: int | None = None) -> dict:
    started = time.perf_counter()

    source = conn.execute(
        "SELECT id FROM log_sources WHERE source_type = %s ORDER BY id LIMIT 1", (source_type,)
    ).fetchone()
    if source is None:
        raise ValueError(f"no log source configured for type {source_type!r}")

    batch_id = conn.execute(
        "INSERT INTO ingest_batches (source_id, filename, uploaded_by) VALUES (%s, %s, %s) RETURNING id",
        (source["id"], filename[:255], user_id),
    ).fetchone()["id"]

    parse = LineParser(source_type, start_year)
    total = parsed = events = 0
    min_time = max_time = None
    # COPY streams rows to Postgres - roughly 10-50x faster than row-by-row INSERTs.
    with conn.cursor() as cur, cur.copy(COPY_SQL) as copy:
        for line in lines:
            if not line.strip():
                continue
            total += 1
            ev = parse(line)
            if ev is None:
                continue
            parsed += 1
            min_time = ev.event_time if min_time is None else min(min_time, ev.event_time)
            max_time = ev.event_time if max_time is None else max(max_time, ev.event_time)
            row = (
                batch_id, source["id"], ev.event_time, ev.event_type, ev.src_ip, ev.username,
                ev.http_method, ev.http_path, ev.http_status, ev.bytes_sent, ev.user_agent, ev.raw,
                ev.command, ev.password, ev.session,
            )
            # "message repeated N times" stands for N real attempts
            for _ in range(ev.repeat):
                copy.write_row(row)
            events += ev.repeat

    conn.execute(
        "UPDATE ingest_batches SET line_count = %s, parsed_count = %s WHERE id = %s",
        (total, parsed, batch_id),
    )
    load_ms = int((time.perf_counter() - started) * 1000)

    rule_results: list[dict] = []
    if run_rules and min_time is not None:
        # look back an hour so bursts that straddle files are still caught
        rule_results = run_detections(conn, since=min_time - timedelta(hours=1))

    return {
        "batch_id": batch_id,
        "lines": total,
        "parsed": parsed,
        "skipped": total - parsed,
        "events": events,
        "first_event": min_time,
        "last_event": max_time,
        "load_ms": load_ms,
        "detections": rule_results,
        "new_alerts": sum(r["new_alerts"] for r in rule_results),
        "total_ms": int((time.perf_counter() - started) * 1000),
    }


def run_detections(conn: Connection, since=None) -> list[dict]:
    if since is None:
        rows = conn.execute("SELECT * FROM run_detections()").fetchall()
    else:
        rows = conn.execute("SELECT * FROM run_detections(%s)", (since,)).fetchall()
    conn.execute("SELECT refresh_ip_risk()")
    conn.execute("SELECT refresh_sessions()")
    return rows
