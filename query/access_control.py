"""
Compiles an authenticated principal into the access-control predicate
evaluated INSIDE the vector search — not applied to its results.

    ACCESS = EXPLICIT_ROLE_MATCH AND CLEARANCE_ALLOWED AND NOT_QUARANTINED

    role_match = role_<r1> OR role_<r2> ...            (the user's own, explicit roles)
              OR ( role_all AND org_wide_approved AND sensitivity_rank <= INTERNAL )

    filter     = policy_version == current
             AND quarantined == False AND needs_review == False
             AND sensitivity_rank <= clearance_rank(user)
             AND role_match

Passed as Chroma's `where=`, so an unauthorized chunk is never a candidate,
never occupies a top-k slot, and is never seen by BM25, the reranker or the LLM.
(query/pipeline.py additionally re-checks every hit with policy.access — the
filter is the primary control, not the only one.)

Fail-closed properties
----------------------
* Chroma matches a clause only when the key EXISTS. Legacy (v1) chunks have no
  `policy_version` / `quarantined` / `org_wide_approved` keys, so they match
  nothing until the migration rewrites them.
* The first six role clauses contain ONLY the user's own roles. Executive does
  not expand to the other departments; HR gains no document access from being HR.
* The org-wide clause is always present for an active, role-bearing employee —
  it never bypasses the clearance clause, and it also pins the tier ceiling and
  the approval flag, so `all` + CONFIDENTIAL/RESTRICTED can never match.
* A principal that is inactive or has no valid role gets an UNSATISFIABLE
  filter (not None — in Chroma `where=None` means "no filter at all").
"""

from __future__ import annotations

from typing import Dict

from config import MAX_TIER_FOR_ALL_ROLES, POLICY_VERSION, TIER_RANK, role_flag
from query.auth import User

# {"quarantined": True} AND {"quarantined": False} can never both hold.
DENY_ALL_FILTER: Dict = {"$and": [{"quarantined": True}, {"quarantined": False}]}


def build_access_filter(user: User) -> Dict:
    if not user.can_retrieve:
        return dict(DENY_ALL_FILTER)

    role_clauses = [{role_flag(r): True} for r in user.roles]
    org_wide = {"$and": [
        {role_flag("all"): True},
        {"org_wide_approved": True},
        {"sensitivity_rank": {"$lte": TIER_RANK[MAX_TIER_FOR_ALL_ROLES]}},
    ]}
    # >= 2 clauses always (>= 1 role + the org-wide clause), as Chroma requires for $or.
    role_match = {"$or": [*role_clauses, org_wide]}
    return {"$and": [
        {"policy_version": POLICY_VERSION},
        {"quarantined": False},
        {"needs_review": False},
        {"sensitivity_rank": {"$lte": TIER_RANK[user.sensitivity_clearance]}},
        role_match,
    ]}
