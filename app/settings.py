"""Runtime configuration, from environment variables. Nothing sensitive has a usable default."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from typing import List


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    env: str = "development"                      # development | test | production
    database_url: str = "postgresql+psycopg://rbrag:rbrag@localhost:5432/rbrag"
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    access_ttl_minutes: int = 15
    refresh_ttl_days: int = 7
    cookie_secure: bool = True                    # refresh cookie is Secure unless explicitly relaxed for local HTTP
    cookie_samesite: str = "strict"
    upload_dir: str = "data/uploads"
    max_upload_bytes: int = 25 * 1024 * 1024
    cors_origins: List[str] = field(default_factory=list)
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    min_password_length: int = 6
    min_temporary_password_length: int = 12

    @property
    def is_production(self) -> bool:
        return self.env == "production"


def load_settings() -> Settings:
    env = os.environ.get("RBRAG_ENV", "development").lower()
    secret = os.environ.get("JWT_SECRET", "")
    if not secret:
        if env == "production":
            raise ConfigError("JWT_SECRET is required in production")
        secret = secrets.token_urlsafe(48)        # ephemeral: tokens die on restart; fine for dev only
    if len(secret) < 32:
        raise ConfigError("JWT_SECRET must be at least 32 characters")
    secure_default = "true" if env == "production" else "false"
    s = Settings(
        env=env,
        database_url=os.environ.get("DATABASE_URL", Settings.database_url),
        jwt_secret=secret,
        access_ttl_minutes=int(os.environ.get("ACCESS_TOKEN_TTL_MINUTES", 15)),
        refresh_ttl_days=int(os.environ.get("REFRESH_TOKEN_TTL_DAYS", 7)),
        cookie_secure=os.environ.get("COOKIE_SECURE", secure_default).lower() == "true",
        upload_dir=os.environ.get("UPLOAD_DIR", "data/uploads"),
        max_upload_bytes=int(os.environ.get("MAX_UPLOAD_BYTES", 25 * 1024 * 1024)),
        cors_origins=[o for o in os.environ.get("CORS_ORIGINS", "").split(",") if o],
    )
    if s.is_production and not s.cookie_secure:
        raise ConfigError("COOKIE_SECURE must be true in production")
    return s
