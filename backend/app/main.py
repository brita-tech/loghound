import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .config import settings
from .db import pool
from .routers import admin, alerts, auth, events, ingest, intel, ips, rules, sessions, stats
from .security import hash_password

log = logging.getLogger("loghound")


def seed_users() -> None:
    """Create the demo admin/analyst accounts on first start (passwords from env)."""
    with pool.connection() as conn:
        for username, role, password in (("admin", "admin", settings.admin_password),
                                         ("analyst", "analyst", settings.analyst_password)):
            if password:
                conn.execute(
                    """INSERT INTO app_users (username, password_hash, role) VALUES (%s, %s, %s)
                       ON CONFLICT (username) DO NOTHING""",
                    (username, hash_password(password), role),
                )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    pool.open(wait=True, timeout=30)
    seed_users()
    yield
    pool.close()


app = FastAPI(title="LogHound API", version="1.0.0", lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json")

for r in (auth, stats, events, sessions, alerts, rules, ips, ingest, intel, admin):
    app.include_router(r.router)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(Exception)
async def unhandled(_request: Request, exc: Exception):
    # never leak stack traces or SQL errors to the client
    log.exception("unhandled error", exc_info=exc)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


@app.get("/api/health")
def health():
    with pool.connection() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}
