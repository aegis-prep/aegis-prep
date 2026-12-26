"""Simulated AI SaaS FastAPI application for Aegis-Prep verification fixtures."""

from __future__ import annotations

import logging
import os
from typing import Callable

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from fastapi.security import OAuth2PasswordBearer
import jwt

audit_logger = logging.getLogger("aegis.audit")

app = FastAPI(title="Acme AI Copilots API", version="1.4.0")
app.add_middleware(HTTPSRedirectMiddleware)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")
JWT_SIGNING_ALG = "HS256"


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Callable) -> Response:
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    signing_key = os.environ.get("JWT_SIGNING_SECRET", "")
    try:
        payload = jwt.decode(token, signing_key, algorithms=[JWT_SIGNING_ALG])
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc
    return payload


def require_role(allowed_roles: set[str]):
    """RBAC dependency guard enforcing role authorization on privileged routes."""

    def _guard(user: dict = Depends(get_current_user)) -> dict:
        role = user.get("role", "viewer")
        if role not in allowed_roles:
            audit_logger.warning("rbac_denied user=%s role=%s", user.get("sub"), role)
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return user

    return _guard


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/v1/admin/audit-summary")
async def admin_summary(user: dict = Depends(require_role({"admin", "security_auditor"}))) -> dict:
    audit_logger.info("admin_summary_accessed actor=%s", user.get("sub"))
    return {"actor": user.get("sub"), "status": "ok"}
