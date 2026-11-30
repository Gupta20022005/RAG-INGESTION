"""
The ONE definition of "may this principal see this content?".

    ACCESS = EXPLICIT_ROLE_MATCH AND CLEARANCE_ALLOWED AND NOT_QUARANTINED

    EXPLICIT_ROLE_MATCH = USER_ROLE_MATCH
                          OR (DOCUMENT_SCOPE == "all" AND DOCUMENT_IS_APPROVED_ORG_WIDE)

Everything that makes an access decision calls into this module, so the rule
cannot drift between layers:

  * query/access_control.py compiles it into the ChromaDB `where` predicate
    (decision made INSIDE the vector search),
  * query/pipeline.py re-checks every hit with `authorize_metadata` before
    reranking and again before the LLM context is built (defence in depth),
  * app/ evaluates it for document listing / detail (`authorize_policy`),
  * migration/ uses `validate_access_state` to prove no migrated record is wider
    than policy allows.

Design rules baked in here
--------------------------
* Fail closed. Anything missing, malformed, legacy (no policy_version), or
  inconsistent is DENIED, never defaulted to a permissive value.
* Booleans must be real booleans. The string "False" is truthy in Python, so
  flag values are compared with `is True` / `is False`, never truthiness.
* "all" is a document scope, not an employee role: a principal carrying it is
  rejected at construction, not quietly tolerated.
* A principal with no valid role retrieves NOTHING (not even org-wide
  documents), and an inactive principal retrieves nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from config import (
    ALL_ROLES_PSEUDO_ROLE,
    LIVE_STATUSES,
    MAX_TIER_FOR_ALL_ROLES,
    ORGANIZATIONAL_ROLES,
    POLICY_VERSION,
    SENSITIVITY_TIERS,
    STATUS_NEEDS_REVIEW,
    TIER_RANK,
    role_flag,
)

QUARANTINE_TIER = "restricted"          # quarantined content is stored at the top tier
_MAX_ALL_RANK = TIER_RANK[MAX_TIER_FOR_ALL_ROLES]


class PolicyViolation(ValueError):
    """An access state that policy forbids (e.g. all + CONFIDENTIAL)."""


class InvalidPrincipalError(ValueError):
    """A principal carrying an invalid role / clearance (e.g. the 'all' pseudo-role)."""


# ---------------------------------------------------------------------------
# Principals
# ---------------------------------------------------------------------------
def normalize_roles(roles: Iterable[str]) -> Tuple[str, ...]:
    """Employee roles -> sorted, de-duplicated, validated tuple.

    Rejects the 'all' pseudo-role and anything outside the six departments. An
    empty result is legal (an employee with no document roles retrieves nothing).
    """
    if isinstance(roles, str):
        raise InvalidPrincipalError("roles must be a collection of role names, not a single string")
    cleaned = []
    for r in roles:
        if not isinstance(r, str):
            raise InvalidPrincipalError(f"role must be a string, got {type(r).__name__}")
        name = r.strip().lower()
        if name == ALL_ROLES_PSEUDO_ROLE:
            raise InvalidPrincipalError(
                "'all' is a document access scope, never an employee role; it cannot be assigned to a principal")
        if name not in ORGANIZATIONAL_ROLES:
            raise InvalidPrincipalError(f"unknown role {r!r}; employee roles are {ORGANIZATIONAL_ROLES}")
        cleaned.append(name)
    return tuple(sorted(set(cleaned)))


def clearance_rank(clearance: str) -> int:
    if clearance not in TIER_RANK:
        raise InvalidPrincipalError(f"unknown sensitivity clearance {clearance!r}; expected one of {SENSITIVITY_TIERS}")
    return TIER_RANK[clearance]


# ---------------------------------------------------------------------------
# Access state invariants (used when WRITING metadata / policies)
# ---------------------------------------------------------------------------
def validate_access_state(
    roles: Sequence[str],
    tier: str,
    *,
    scope_all: bool = False,
    org_wide_approved: bool = False,
    quarantined: bool = False,
) -> None:
    """Raise PolicyViolation if this combination may not be stored.

    Invariants:
      * roles are valid departments, never 'all'
      * tier is one of the four tiers
      * scope_all  -> approved, tier <= INTERNAL, and NO departmental roles
                      (org-wide is a scope of its own, not a role union)
      * quarantined -> no roles, not org-wide, not approved, tier RESTRICTED
      * otherwise  -> at least one role (an un-owned live document is not allowed)
    """
    if tier not in TIER_RANK:
        raise PolicyViolation(f"invalid tier {tier!r}")
    try:
        norm = normalize_roles(roles)
    except InvalidPrincipalError as e:
        raise PolicyViolation(str(e)) from e

    if quarantined:
        if norm or scope_all or org_wide_approved:
            raise PolicyViolation("a quarantined record must have no roles and no org-wide scope")
        if tier != QUARANTINE_TIER:
            raise PolicyViolation(f"a quarantined record must be {QUARANTINE_TIER!r}, got {tier!r}")
        return
    if scope_all:
        if not org_wide_approved:
            raise PolicyViolation("org-wide ('all') scope requires explicit approval")
        if TIER_RANK[tier] > _MAX_ALL_RANK:
            raise PolicyViolation(f"'all' is not permitted above {MAX_TIER_FOR_ALL_ROLES} (got {tier!r})")
        if norm:
            raise PolicyViolation("org-wide ('all') scope cannot be combined with departmental roles")
        return
    if org_wide_approved:
        raise PolicyViolation("org_wide_approved is only meaningful together with the 'all' scope")
    if not norm:
        raise PolicyViolation("a live record needs at least one explicit departmental role (or an approved 'all' scope)")


# ---------------------------------------------------------------------------
# Content policy (what a chunk / document says about who may read it)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ContentPolicy:
    roles: FrozenSet[str]
    scope_all: bool
    org_wide_approved: bool
    tier: str
    quarantined: bool
    status: str

    @property
    def rank(self) -> int:
        return TIER_RANK[self.tier]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

    def __bool__(self) -> bool:  # `if authorize(...)` works, but prefer `.allowed`
        return self.allowed


def _flag(meta: Mapping[str, Any], key: str) -> Optional[bool]:
    v = meta.get(key)
    return v if isinstance(v, bool) else None   # NOT truthiness: "False" must not pass


def parse_chunk_policy(meta: Mapping[str, Any]) -> Optional[ContentPolicy]:
    """Chunk metadata -> ContentPolicy, or None if it is legacy / malformed / inconsistent.

    None means DENY. A record is only readable when its metadata is complete,
    current (policy_version), and internally consistent.
    """
    if meta.get("policy_version") != POLICY_VERSION:
        return None                                     # legacy (v1) or unknown contract
    quarantined = _flag(meta, "quarantined")
    scope_all = _flag(meta, "role_all")
    approved = _flag(meta, "org_wide_approved")
    if quarantined is None or scope_all is None or approved is None:
        return None
    flags = {r: _flag(meta, role_flag(r)) for r in ORGANIZATIONAL_ROLES}
    if any(v is None for v in flags.values()):
        return None
    tier = meta.get("sensitivity_tier")
    rank = meta.get("sensitivity_rank")
    if tier not in TIER_RANK or isinstance(rank, bool) or rank != TIER_RANK[tier]:
        return None                                     # tier / rank disagree
    status = meta.get("classification_status")
    if not isinstance(status, str):
        return None
    if _flag(meta, "needs_review") is None or _flag(meta, "needs_review") != quarantined:
        return None                                     # needs_review mirrors quarantined
    roles = frozenset(r for r, v in flags.items() if v)
    try:
        validate_access_state(sorted(roles), tier, scope_all=scope_all,
                              org_wide_approved=approved, quarantined=quarantined)
    except PolicyViolation:
        return None
    if quarantined != (status == STATUS_NEEDS_REVIEW):
        return None
    return ContentPolicy(roles, scope_all, approved, tier, quarantined, status)


# ---------------------------------------------------------------------------
# The decision
# ---------------------------------------------------------------------------
def authorize_policy(principal: Any, policy: Optional[ContentPolicy]) -> Decision:
    """ACCESS = EXPLICIT_ROLE_MATCH AND CLEARANCE_ALLOWED AND NOT_QUARANTINED."""
    if not getattr(principal, "is_active", False) is True:
        return Decision(False, "principal_inactive")
    try:
        roles = set(normalize_roles(principal.roles))
        user_rank = clearance_rank(principal.sensitivity_clearance)
    except InvalidPrincipalError:
        return Decision(False, "principal_invalid")
    if not roles:
        return Decision(False, "principal_has_no_roles")
    if policy is None:
        return Decision(False, "content_policy_missing_or_legacy")
    if policy.quarantined or policy.status not in LIVE_STATUSES:
        return Decision(False, "content_quarantined")
    if policy.rank > user_rank:
        return Decision(False, "clearance_too_low")
    if roles & policy.roles:
        return Decision(True, "role_match")
    if policy.scope_all and policy.org_wide_approved and policy.rank <= _MAX_ALL_RANK:
        return Decision(True, "org_wide_approved")
    return Decision(False, "no_role_match")


def authorize_metadata(principal: Any, meta: Mapping[str, Any]) -> Decision:
    return authorize_policy(principal, parse_chunk_policy(meta))


def partition_authorized(principal: Any, hits: Sequence[Dict]) -> Tuple[List[Dict], List[Tuple[Dict, Decision]]]:
    """Split retrieval hits into (allowed, [(denied_hit, decision), ...])."""
    allowed, denied = [], []
    for h in hits:
        d = authorize_metadata(principal, h.get("metadata") or {})
        (allowed if d.allowed else denied).append(h if d.allowed else (h, d))
    return allowed, denied
