"""Connection pool + helpers.

All SQL in this project uses server-side parameters (%s placeholders) or
psycopg.sql composition for identifiers. User input is never formatted into SQL
strings, which is what prevents SQL injection.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from psycopg import Connection
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import settings

pool = ConnectionPool(
    settings.database_url,
    min_size=1,
    max_size=10,
    open=False,
    kwargs={"row_factory": dict_row, "options": "-c statement_timeout=30000"},
)


@contextmanager
def transaction(user_id: int | None = None) -> Iterator[Connection]:
    """Borrow a connection and run everything inside one transaction.

    If user_id is given, it is exposed to triggers via a transaction-local
    setting so the audit trigger can record *who* changed an alert.
    """
    with pool.connection() as conn:
        with conn.transaction():
            if user_id is not None:
                conn.execute("SELECT set_config('loghound.user_id', %s, true)", (str(user_id),))
            yield conn


def audit(conn: Connection, user_id: int | None, action: str, target: str | None = None,
          details: dict | None = None) -> None:
    from psycopg.types.json import Jsonb

    conn.execute(
        "INSERT INTO audit_log (user_id, action, target, details) VALUES (%s, %s, %s, %s)",
        (user_id, action, target, Jsonb(details or {})),
    )
