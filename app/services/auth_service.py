"""Authentication: login, refresh-token rotation with reuse detection, logout, password change, and
resolution of an access token to the principal the query pipeline uses."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional, Set

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.errors import ApiError, bad_request, unauthorized
from app.models import RefreshToken, User as DBUser
from app.permissions import effective_permissions
from app.security import (create_access_token, decode_access_token, hash_password, hash_refresh_token, needs_rehash,
                          new_refresh_token, password_problems, verify_password)
from app.settings import Settings
from query.auth import User as Principal

GENERIC_LOGIN_ERROR = "Invalid email or password."


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    """SQLite returns naive datetimes; treat them as UTC."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass
class AuthContext:
    """Everything a request needs, resolved FRESH from the database."""
    db_user: DBUser
    principal: Principal                   # immutable; what QueryPipeline and the policy layer see
    permissions: Set[str]


def to_principal(u: DBUser) -> Principal:
    return Principal(user_id=str(u.id), roles=u.roles, sensitivity_clearance=u.sensitivity_clearance, is_active=bool(u.is_active))


@dataclass
class TokenPair:
    access_token: str
    access_expires_at: datetime
    refresh_token: str
    refresh_expires_at: datetime


def _issue(session: Session, user: DBUser, settings: Settings, family_id: uuid.UUID, ip=None, ua=None) -> TokenPair:
    access, a_exp = create_access_token(user.id, settings)
    raw, hashed = new_refresh_token()
    r_exp = _now() + timedelta(days=settings.refresh_ttl_days)
    session.add(RefreshToken(user_id=user.id, family_id=family_id, token_hash=hashed, expires_at=r_exp,
                             ip=(ip or None), user_agent=(ua or "")[:300] or None))
    return TokenPair(access, a_exp, raw, r_exp)


def _revoke_family(session: Session, family_id: uuid.UUID, reason: str) -> None:
    for t in session.scalars(select(RefreshToken).where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))):
        t.revoked_at, t.revoked_reason = _now(), reason


def revoke_all_for_user(session: Session, user_id: uuid.UUID, reason: str) -> int:
    n = 0
    for t in session.scalars(select(RefreshToken).where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))):
        t.revoked_at, t.revoked_reason = _now(), reason
        n += 1
    return n


# -- login ------------------------------------------------------------------
def login(session: Session, settings: Settings, email: str, password: str, *, ip=None, ua=None, request_id=None):
    email_n = (email or "").strip().lower()
    user = session.scalar(select(DBUser).where(DBUser.email == email_n))
    ok = verify_password(password, user.password_hash if user else None)     # always burns one hash verification
    locked = bool(user and _aware(user.locked_until) and _aware(user.locked_until) > _now())
    if not user or not ok or locked or not user.is_active:
        if user:
            reason = "locked" if locked else ("inactive" if not user.is_active else "bad_password")
            if not ok and not locked:
                user.failed_login_count += 1
                if user.failed_login_count >= settings.max_failed_logins:
                    user.locked_until = _now() + timedelta(minutes=settings.lockout_minutes)
                    user.failed_login_count = 0
                    audit.record(session, "auth.account_locked", actor_id=user.id, target_type="user", target_id=str(user.id), ip=ip, request_id=request_id)
            audit.record(session, "auth.login_failed", actor_id=user.id, target_type="user", target_id=str(user.id), details={"reason": reason}, ip=ip, request_id=request_id)
        else:
            audit.record(session, "auth.login_failed", details={"reason": "unknown_account"}, ip=ip, request_id=request_id)
        session.commit()
        raise unauthorized(GENERIC_LOGIN_ERROR, "INVALID_CREDENTIALS")       # identical for every failure mode
    user.failed_login_count, user.locked_until, user.last_login_at = 0, None, _now()
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    pair = _issue(session, user, settings, uuid.uuid4(), ip, ua)
    audit.record(session, "auth.login", actor_id=user.id, target_type="user", target_id=str(user.id), ip=ip, request_id=request_id)
    session.commit()
    return user, pair


# -- refresh (rotation + reuse detection) -----------------------------------------------
def refresh(session: Session, settings: Settings, raw_token: Optional[str], *, ip=None, ua=None, request_id=None):
    if not raw_token:
        raise unauthorized("Session expired. Please sign in again.", "INVALID_REFRESH")
    row = session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(raw_token)).with_for_update())
    if row is None:
        raise unauthorized("Session expired. Please sign in again.", "INVALID_REFRESH")
    if row.revoked_at is not None:
        # A rotated/revoked token was presented again: assume it was stolen and kill the whole login.
        _revoke_family(session, row.family_id, "reuse_detected")
        audit.record(session, "auth.refresh_reuse_detected", actor_id=row.user_id, target_type="user", target_id=str(row.user_id),
                     details={"family_id": str(row.family_id)}, ip=ip, request_id=request_id)
        session.commit()
        raise unauthorized("Session expired. Please sign in again.", "INVALID_REFRESH")
    user = session.get(DBUser, row.user_id)
    if _aware(row.expires_at) <= _now() or user is None or not user.is_active:
        row.revoked_at, row.revoked_reason = _now(), "expired_or_inactive"
        session.commit()
        raise unauthorized("Session expired. Please sign in again.", "INVALID_REFRESH")
    pair = _issue(session, user, settings, row.family_id, ip, ua)
    new_row = session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(pair.refresh_token)))
    row.revoked_at, row.revoked_reason = _now(), "rotated"
    row.replaced_by = new_row.id if new_row else None
    session.commit()
    return user, pair


def logout(session: Session, raw_token: Optional[str], *, ip=None, request_id=None) -> None:
    """Idempotent. Revokes the whole token family so the login is dead everywhere."""
    if raw_token:
        row = session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(raw_token)))
        if row is not None:
            _revoke_family(session, row.family_id, "logout")
            audit.record(session, "auth.logout", actor_id=row.user_id, target_type="user", target_id=str(row.user_id), ip=ip, request_id=request_id)
            session.commit()


# -- access token -> principal ------------------------------------------------------------
def authenticate_access_token(session: Session, settings: Settings, token: str) -> AuthContext:
    try:
        claims = decode_access_token(token, settings)
        user_id = uuid.UUID(claims["sub"])
    except (jwt.PyJWTError, ValueError, KeyError):
        raise unauthorized("Invalid or expired token.", "INVALID_TOKEN")
    user = session.get(DBUser, user_id)
    if user is None or not user.is_active:
        raise unauthorized("Invalid or expired token.", "INVALID_TOKEN")
    pwd_at = _aware(user.password_changed_at)
    if pwd_at and claims["iat"] < int(pwd_at.timestamp()):
        raise unauthorized("Invalid or expired token.", "INVALID_TOKEN")      # issued before the last password change
    return AuthContext(user, to_principal(user), effective_permissions(user.roles, user.explicit_permissions))


# -- password change ------------------------------------------------------------------------
def change_password(session: Session, settings: Settings, user: DBUser, current: str, new: str, *, ip=None, ua=None, request_id=None) -> TokenPair:
    if not verify_password(current, user.password_hash):
        audit.record(session, "auth.password_change_failed", actor_id=user.id, target_type="user", target_id=str(user.id), ip=ip, request_id=request_id)
        session.commit()
        raise ApiError(400, "INVALID_CURRENT_PASSWORD", "Current password is incorrect.")
    problems = password_problems(new, settings, email=user.email, name=user.name)
    if verify_password(new, user.password_hash):
        problems.append("must differ from the current password")
    if problems:
        raise ApiError(422, "WEAK_PASSWORD", "New password " + "; ".join(problems) + ".")
    user.password_hash = hash_password(new)
    user.password_changed_at = _now() + timedelta(seconds=0)
    user.must_change_password = False
    revoked = revoke_all_for_user(session, user.id, "password_changed")      # every other session dies
    pair = _issue(session, user, settings, uuid.uuid4(), ip, ua)
    audit.record(session, "auth.password_changed", actor_id=user.id, target_type="user", target_id=str(user.id),
                 details={"sessions_revoked": revoked}, ip=ip, request_id=request_id)
    session.commit()
    return pair
