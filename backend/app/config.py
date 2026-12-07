"""Settings come from environment variables (12-factor style). Never hardcode secrets."""
import os
from dataclasses import dataclass


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable {name}")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str
    jwt_secret: str
    jwt_ttl_minutes: int
    cookie_secure: bool
    admin_password: str | None
    analyst_password: str | None
    max_upload_mb: int


def load_settings() -> Settings:
    secret = _required("JWT_SECRET")
    if len(secret) < 32:
        raise RuntimeError("JWT_SECRET must be at least 32 characters")
    return Settings(
        database_url=_required("DATABASE_URL"),
        jwt_secret=secret,
        jwt_ttl_minutes=int(os.environ.get("JWT_TTL_MINUTES", "480")),
        cookie_secure=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
        admin_password=os.environ.get("ADMIN_PASSWORD"),
        analyst_password=os.environ.get("ANALYST_PASSWORD"),
        max_upload_mb=int(os.environ.get("MAX_UPLOAD_MB", "50")),
    )


settings = load_settings()
