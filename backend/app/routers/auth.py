from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from ..config import settings
from ..db import audit, transaction
from ..security import (COOKIE_NAME, create_token, get_current_user, login_limiter,
                        verify_password)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response):
    ip = request.client.host if request.client else "unknown"
    username = body.username.strip().lower()

    if login_limiter.is_blocked(ip, username):
        with transaction() as conn:
            audit(conn, None, "auth.login_blocked", f"user:{username}", {"ip": ip})
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Too many failed attempts. Try again in a few minutes.")

    with transaction() as conn:
        user = conn.execute(
            "SELECT id, username, role, password_hash FROM app_users WHERE username = %s", (username,)
        ).fetchone()
        ok = verify_password(body.password, user["password_hash"] if user else None)
        if ok:
            login_limiter.reset(ip, username)
            audit(conn, user["id"], "auth.login", f"user:{username}", {"ip": ip})
        else:
            login_limiter.record_failure(ip, username)
            audit(conn, None, "auth.login_failed", f"user:{username}", {"ip": ip})
    # raise only after the transaction commits, so the failed attempt stays in the audit log
    if not ok:
        # same message whether the user exists or not
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password")

    response.set_cookie(
        COOKIE_NAME, create_token(user["id"], user["role"]),
        max_age=settings.jwt_ttl_minutes * 60, httponly=True, samesite="strict",
        secure=settings.cookie_secure, path="/",
    )
    return {"id": user["id"], "username": user["username"], "role": user["role"]}


@router.post("/logout", status_code=204)
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")


@router.get("/me")
def me(user: dict = Depends(get_current_user)):
    return user
