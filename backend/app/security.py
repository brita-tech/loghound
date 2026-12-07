"""Authentication: bcrypt password hashes, JWTs in an httpOnly cookie, role checks.

Why a cookie instead of localStorage? JavaScript can't read an httpOnly cookie,
so an XSS bug can't steal the session token. SameSite=Strict stops the browser
from sending it on cross-site requests, which blocks CSRF.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status

from .config import settings
from .db import pool

COOKIE_NAME = "loghound_session"
ALGORITHM = "HS256"

# A real bcrypt hash of a random string. Used when the username doesn't exist so
# a login takes the same time either way (prevents username enumeration by timing).
_DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt()).decode()


def hash_password(password: str) -> str:
    # bcrypt only uses the first 72 bytes of a password
    return bcrypt.hashpw(password.encode()[:72], bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, password_hash: str | None) -> bool:
    candidate = (password_hash or _DUMMY_HASH).encode()
    ok = bcrypt.checkpw(password.encode()[:72], candidate)
    return ok and password_hash is not None


def create_token(user_id: int, role: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "role": role, "iat": now,
               "exp": now + timedelta(minutes=settings.jwt_ttl_minutes)}
    return jwt.encode(payload, settings.jwt_secret, algorithm=ALGORITHM)


def get_current_user(request: Request) -> dict:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not signed in")
    try:
        # algorithms= is pinned, so a token signed with "none" or RS256 is rejected
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired or invalid")
    with pool.connection() as conn:
        user = conn.execute(
            "SELECT id, username, role FROM app_users WHERE id = %s", (int(payload["sub"]),)
        ).fetchone()
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User no longer exists")
    return user


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin role required")
    return user


class LoginRateLimiter:
    """Sliding-window limiter: max N failed logins per (ip, username) per window.

    In-memory is fine for a single API instance; with several instances you'd
    move this to Redis.
    """

    def __init__(self, max_failures: int = 5, window_seconds: int = 300):
        self.max_failures, self.window = max_failures, window_seconds
        self._failures: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key) -> deque[float]:
        q = self._failures[key]
        cutoff = time.monotonic() - self.window
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def is_blocked(self, ip: str, username: str) -> bool:
        with self._lock:
            return len(self._prune((ip, username))) >= self.max_failures

    def record_failure(self, ip: str, username: str) -> None:
        with self._lock:
            self._prune((ip, username)).append(time.monotonic())

    def reset(self, ip: str, username: str) -> None:
        with self._lock:
            self._failures.pop((ip, username), None)


login_limiter = LoginRateLimiter()
