"""Password hashing (Argon2id), access-token JWTs, opaque refresh tokens."""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.settings import Settings

_ph = PasswordHasher()                       # Argon2id, library defaults (RFC 9106 low-memory profile)
_DUMMY_HASH = _ph.hash("dummy-password-for-constant-time-checks")

_COMMON = {"password1234", "123456789012", "qwertyuiop12", "letmein12345", "administrator", "welcome12345", "changeme1234"}


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, hashed: Optional[str]) -> bool:
    """Constant-ish time whether or not the account exists (hashed=None verifies a dummy)."""
    try:
        return _ph.verify(hashed or _DUMMY_HASH, pw) and hashed is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(hashed: str) -> bool:
    return _ph.check_needs_rehash(hashed)


def password_problems(pw: str, settings: Settings, *, email: str = "", name: str = "",
                      min_length: Optional[int] = None) -> list[str]:
    """Length-first policy (NIST 800-63B): no composition rules, but block the obvious."""
    out = []
    required_length = settings.min_password_length if min_length is None else min_length
    if len(pw) < required_length:
        out.append(f"must be at least {required_length} characters")
    if len(pw) > 128:
        out.append("must be at most 128 characters")
    low = pw.lower()
    if low in _COMMON or len(set(pw)) < 5:
        out.append("is too common or too repetitive")
    local = email.split("@")[0].lower()
    if local and len(local) >= 4 and local in low:
        out.append("must not contain your email name")
    for part in re.split(r"\W+", name.lower()):
        if len(part) >= 4 and part in low:
            out.append("must not contain your name")
            break
    return out


# -- tokens ---------------------------------------------------------------
def create_access_token(user_id: uuid.UUID, settings: Settings, now: Optional[datetime] = None) -> tuple[str, datetime]:
    """Deliberately carries NO roles, clearance or permissions: those are loaded from the database on every
    request, so a role/clearance change or deactivation takes effect immediately and nothing the client
    holds can assert its own access."""
    now = now or datetime.now(timezone.utc)
    exp = now + timedelta(minutes=settings.access_ttl_minutes)
    payload = {"sub": str(user_id), "jti": uuid.uuid4().hex, "typ": "access", "iat": int(now.timestamp()), "exp": int(exp.timestamp())}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm), exp


def decode_access_token(token: str, settings: Settings) -> dict:
    """Raises jwt.PyJWTError on any problem. The algorithm is pinned (no 'none', no algorithm confusion)."""
    claims = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm],
                        options={"require": ["exp", "iat", "sub", "typ"]})
    if claims.get("typ") != "access":
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def new_refresh_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(48)
    return raw, hash_refresh_token(raw)


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
