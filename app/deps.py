from __future__ import annotations

from typing import Callable, Iterator, Optional

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.errors import ApiError, forbidden, unauthorized
from app.services.auth_service import AuthContext, authenticate_access_token
from app.settings import Settings

_bearer = HTTPBearer(auto_error=False)


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def client_ip(request: Request) -> Optional[str]:
    return request.client.host if request.client else None


def request_id(request: Request) -> Optional[str]:
    return getattr(request.state, "request_id", None)


def get_auth_any(creds: Optional[HTTPAuthorizationCredentials] = Depends(_bearer), db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings)) -> AuthContext:
    """Authenticated + active. Roles, clearance and permissions come from the DATABASE, never from the request."""
    if creds is None or creds.scheme.lower() != "bearer":
        raise unauthorized()
    return authenticate_access_token(db, settings, creds.credentials)


def get_auth(ctx: AuthContext = Depends(get_auth_any)) -> AuthContext:
    if ctx.db_user.must_change_password:
        raise ApiError(403, "PASSWORD_CHANGE_REQUIRED", "You must change your temporary password before continuing.")
    return ctx


def require_permission(*needed: str) -> Callable:
    def dep(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
        missing = [p for p in needed if p not in ctx.permissions]
        if missing:
            raise forbidden("You do not have permission to do that.", "INSUFFICIENT_PERMISSION")
        return ctx
    return dep
