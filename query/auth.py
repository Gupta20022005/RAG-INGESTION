"""
Authenticated principal + role verification for the query pipeline.

The hardcoded demo-token directory that used to live here is gone. Identity now
comes from the database-backed auth service (app/services/auth_service.py),
which is registered at start-up with `set_authenticator(...)`. Until one is
registered, `authenticate_user` REFUSES every token (fail closed) — there is no
built-in credential.

The rest of the query pipeline depends only on the `User` principal below.

Principal rules (policy v2)
---------------------------
* roles are explicitly assigned departmental roles, nothing else. The 'all'
  pseudo-role is a DOCUMENT scope and is rejected here, at construction.
* no role implies another: Executive does NOT carry the other departments.
* clearance is stored separately from roles and is never derived from them.
* the principal is deeply immutable (roles is a tuple). The previous
  `List[str]` field let `user.roles.append(...)` widen a "frozen" principal.
* `is_active` is required, with no default, so a caller that forgets it fails
  loudly instead of silently authenticating an inactive account.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Tuple

from config import ORGANIZATIONAL_ROLES, SENSITIVITY_TIERS, TIER_RANK
from policy.access import InvalidPrincipalError, clearance_rank, normalize_roles


class AuthenticationError(Exception):
    pass


@dataclass(frozen=True)
class User:
    user_id: str
    roles: Tuple[str, ...]
    sensitivity_clearance: str
    is_active: bool

    def __post_init__(self):
        # Normalise AFTER construction but BEFORE anyone can hold the object.
        # object.__setattr__ is the sanctioned way to initialise a frozen dataclass.
        object.__setattr__(self, "roles", normalize_roles(self.roles))
        clearance_rank(self.sensitivity_clearance)               # validates
        if not isinstance(self.is_active, bool):
            raise InvalidPrincipalError("is_active must be a bool")
        if not isinstance(self.user_id, str) or not self.user_id:
            raise InvalidPrincipalError("user_id must be a non-empty string")

    @property
    def can_retrieve(self) -> bool:
        """An inactive principal, or one with no valid role, retrieves nothing."""
        return self.is_active and bool(self.roles)


# ---------------------------------------------------------------------------
# Pluggable authenticator (registered by the application at start-up)
# ---------------------------------------------------------------------------
_Authenticator = Callable[[str], User]
_authenticator: Optional[_Authenticator] = None


def set_authenticator(fn: Optional[_Authenticator]) -> None:
    global _authenticator
    _authenticator = fn


def authenticate_user(auth_token: str) -> User:
    """Resolve a bearer credential to a principal via the registered, DB-backed
    authenticator. Raises AuthenticationError for anything it cannot verify —
    including when no authenticator has been registered."""
    if _authenticator is None:
        raise AuthenticationError("No authentication provider is configured.")
    if not isinstance(auth_token, str) or not auth_token:
        raise AuthenticationError("Missing credential.")
    return _authenticator(auth_token)


def verify_role(user: User, required_roles: Optional[Iterable[str]] = None) -> bool:
    """May this principal use a feature gated on `required_roles`?

    * an inactive principal is never allowed;
    * no requirement  -> any active principal passes;
    * otherwise the principal must hold at least one of the required roles
      EXPLICITLY. (There is no 'all' bypass: that pseudo-role is not a role.)

    Unknown role names raise ValueError instead of silently allowing or denying.
    """
    if not user.is_active:
        return False
    if not required_roles:
        return True
    required = list(required_roles)
    bad = [r for r in required if r not in ORGANIZATIONAL_ROLES]
    if bad:
        raise ValueError(f"unknown required role(s) {bad}; expected a subset of {ORGANIZATIONAL_ROLES}")
    return any(r in user.roles for r in required)


def allowed_sensitivity_tiers(user: User) -> List[str]:
    max_rank = TIER_RANK[user.sensitivity_clearance]
    return [tier for tier, rank in TIER_RANK.items() if rank <= max_rank]
