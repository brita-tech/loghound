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
    abuseipdb_api_key: str | None
    intel_daily_budget: int
    intel_ttl_hours: int
    virustotal_api_key: str | None
    vt_daily_budget: int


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
        # optional: threat intel is simply off without a key
        abuseipdb_api_key=os.environ.get("ABUSEIPDB_API_KEY") or None,
        intel_daily_budget=int(os.environ.get("INTEL_DAILY_BUDGET", "900")),   # free tier: 1,000/day
        intel_ttl_hours=int(os.environ.get("INTEL_TTL_HOURS", "24")),
        virustotal_api_key=os.environ.get("VIRUSTOTAL_API_KEY") or None,          # optional, like AbuseIPDB
        vt_daily_budget=int(os.environ.get("VT_DAILY_BUDGET", "450")),             # free tier: 500/day
    )


settings = load_settings()
