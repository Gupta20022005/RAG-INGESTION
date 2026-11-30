"""
Attaches the per-chunk metadata contract (policy v2):

    identity     doc_id, source, page, section, ingested_at
    access       allowed_roles ("hr,legal" | "all" | ""), role_<dept> flags (six),
                 role_all, org_wide_approved, sensitivity_tier, sensitivity_rank
    state        quarantined, needs_review (== quarantined), classification_status,
                 classification_method, chunk_override, policy_version
    review only  proposed_roles, proposed_scope_all, proposed_tier, quarantine_reason
                 (what the classifier WOULD have chosen — never read by authorisation)

Chunks INHERIT the document-level classification, then ingestion.classify.
validate_chunk() may tighten (never loosen) an individual chunk.

Quarantine is explicit and deny-all:
    classification_status = needs_review, quarantined = True, allowed_roles = "",
    every role flag False (role_all included), sensitivity_tier = restricted,
    sensitivity_rank = 3.
An empty role set is therefore a normal, supported state.

Multi-role storage: Chroma filters compare scalars, so besides the readable
`allowed_roles` string each chunk carries one boolean flag per role
(role_hr=True, role_legal=False, ...). The query-side filter is then "any of
the user's role flags is True" (query/access_control.py). sensitivity_rank is
stored beside the tier so the clearance check is a numeric $lte.

Every state written here passes policy.access.validate_access_state, so an
invalid combination (all + CONFIDENTIAL, quarantined-with-roles, a live record
with no owner, ...) cannot be persisted.
"""

from __future__ import annotations
import hashlib
import os
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Union

from config import (
    ALL_ROLES_PSEUDO_ROLE, DEFAULT_SENSITIVITY_TIER, MAX_TIER_FOR_ALL_ROLES, ORGANIZATIONAL_ROLES,
    POLICY_VERSION, STATUS_MANUAL, STATUS_NEEDS_REVIEW, TIER_RANK, role_flag,
)
from ingestion.classify import DocumentClassification, validate_chunk, _policy_problems, _quarantine
from policy.access import validate_access_state

_REASON_MAX = 300


def make_doc_id(file_path: str) -> str:
    return hashlib.sha1(os.path.abspath(file_path).encode("utf-8")).hexdigest()[:16]


def make_chunk_id(doc_id: str, chunk_index: int) -> str:
    return f"{doc_id}::chunk-{chunk_index}"


def _split_roles(roles: Union[str, Sequence[str]]) -> List[str]:
    """Role names from a CSV string or a list. Unknown names raise ValueError (typos are not data)."""
    if isinstance(roles, str):
        roles = roles.split(",")
    cleaned = list(dict.fromkeys(r.strip().lower() for r in roles if r and r.strip()))
    bad = [r for r in cleaned if r not in ORGANIZATIONAL_ROLES and r != ALL_ROLES_PSEUDO_ROLE]
    if bad or not cleaned:
        raise ValueError(f"Invalid role(s) {bad or roles}; expected a subset of "
                         f"{ORGANIZATIONAL_ROLES} (or the document scope {ALL_ROLES_PSEUDO_ROLE!r})")
    return cleaned


def access_metadata(
    roles: Sequence[str],
    tier: str,
    *,
    scope_all: bool = False,
    org_wide_approved: bool = False,
    quarantined: bool = False,
    status: Optional[str] = None,
    proposed_roles: Sequence[str] = (),
    proposed_scope_all: bool = False,
    proposed_tier: Optional[str] = None,
    quarantine_reason: str = "",
) -> Dict:
    """The access-control fields for one chunk. Raises PolicyViolation on an invalid state."""
    roles = list(roles)
    validate_access_state(roles, tier, scope_all=scope_all, org_wide_approved=org_wide_approved,
                          quarantined=quarantined)
    meta = {
        "policy_version": POLICY_VERSION,
        "allowed_roles": ALL_ROLES_PSEUDO_ROLE if scope_all else ",".join(roles),
        "sensitivity_tier": tier,
        "sensitivity_rank": TIER_RANK[tier],
        "quarantined": quarantined,
        "needs_review": quarantined,
        "org_wide_approved": bool(org_wide_approved and scope_all),
        "classification_status": STATUS_NEEDS_REVIEW if quarantined else (status or "classified"),
        "proposed_roles": ",".join(proposed_roles),
        "proposed_scope_all": bool(proposed_scope_all),
        "proposed_tier": proposed_tier or "",
        "quarantine_reason": (quarantine_reason or "")[:_REASON_MAX],
        role_flag(ALL_ROLES_PSEUDO_ROLE): bool(scope_all),
    }
    for r in ORGANIZATIONAL_ROLES:
        meta[role_flag(r)] = (r in roles) and not quarantined
    return meta


def classification_from_assignment(
    roles: Union[str, Sequence[str]],
    tier: str,
    *,
    org_wide_approved: bool = False,
    method: str = "manual",
) -> DocumentClassification:
    """A MANUAL assignment (administrator / reviewer / programmatic override) -> DocumentClassification.

    Policy problems QUARANTINE instead of being fixed up: an 'all' mixed with departments, 'all'
    above INTERNAL, 'all' without approval, or an unapproved role combination never goes live.
    Invalid role names / tiers raise ValueError.
    """
    if tier not in TIER_RANK:
        raise ValueError(f"Invalid tier {tier!r}; expected one of {list(TIER_RANK)}")
    names = _split_roles(roles)
    wants_all = ALL_ROLES_PSEUDO_ROLE in names
    depts = [r for r in names if r != ALL_ROLES_PSEUDO_ROLE]

    def q(why: str) -> DocumentClassification:
        return _quarantine(f"manual assignment rejected: {why}", method=method, proposed_roles=depts,
                           proposed_scope_all=wants_all, proposed_tier=tier)

    if wants_all:
        if depts:
            return q('"all" cannot be combined with departmental roles')
        if TIER_RANK[tier] > TIER_RANK[MAX_TIER_FOR_ALL_ROLES]:
            return q(f'"all" is not permitted above {MAX_TIER_FOR_ALL_ROLES} (got {tier})')
        if not org_wide_approved:
            return q("org-wide scope requires an authorised approval")
        return DocumentClassification([], tier, method, None, f"{method} org-wide assignment (approved)", False,
                                      "", scope_all=True, org_wide_approved=True)
    problems = _policy_problems(depts, tier)
    if problems:
        return q("; ".join(problems))
    return DocumentClassification(depts, tier, method, None, f"{method} assignment", False)


def attach_metadata(
    chunks: List[Dict],
    file_path: str,
    doc_classification: Optional[DocumentClassification] = None,
    allowed_roles: Optional[Union[str, List[str]]] = None,
    sensitivity_tier: Optional[str] = None,
    *,
    doc_id: Optional[str] = None,
    source: Optional[str] = None,
    org_wide_approved: bool = False,
) -> List[Dict]:
    """
    Pass `doc_classification` (from ingestion.classify.classify_document) for the normal automatic
    path. A manual override (`allowed_roles` / `sensitivity_tier`) is policy-validated and quarantined
    if it breaks policy. With NO classification at all the document is QUARANTINED: no roles,
    RESTRICTED, needs review — it is never public and never org-wide by default.
    Chunk-level tightening applies in every case.

    `doc_id` / `source` override the values otherwise derived from `file_path` (uploads are stored
    under a server-generated name but are cited by their original file name).
    """
    doc_id = doc_id or make_doc_id(file_path)
    source = source or os.path.basename(file_path)
    ingested_at = datetime.now(timezone.utc).isoformat()

    if allowed_roles is not None or sensitivity_tier is not None:
        tier = sensitivity_tier if sensitivity_tier is not None else DEFAULT_SENSITIVITY_TIER
        if allowed_roles is None:
            doc = _quarantine("manual tier given without roles (ownership unknown)", method="manual",
                              proposed_tier=tier if tier in TIER_RANK else None)
        else:
            doc = classification_from_assignment(allowed_roles, tier, org_wide_approved=org_wide_approved)
    elif doc_classification is not None:
        doc = doc_classification
        # Revalidate at the metadata boundary: callers may build a DocumentClassification directly.
        try:
            validate_access_state(doc.roles, doc.tier, scope_all=doc.scope_all,
                                  org_wide_approved=doc.org_wide_approved, quarantined=doc.needs_review)
        except ValueError as e:
            doc = _quarantine(f"classification failed revalidation: {e}", method=doc.method,
                              proposed_roles=[r for r in doc.roles if r in ORGANIZATIONAL_ROLES],
                              proposed_scope_all=doc.scope_all or doc.proposed_scope_all,
                              proposed_tier=doc.tier if doc.tier in TIER_RANK else None)
        else:
            # An approved org-wide scope or a live department set must still be policy-approved.
            problems = [] if doc.scope_all or doc.needs_review else _policy_problems(doc.roles, doc.tier)
            if problems:
                doc = _quarantine("; ".join(problems), method=doc.method, proposed_roles=doc.roles,
                                  proposed_tier=doc.tier)
    else:
        doc = _quarantine("no classification supplied", method="default")

    enriched = []
    for chunk in chunks:
        cc = validate_chunk(chunk["text"], doc)
        if cc.quarantined:
            reason = doc.reason if doc.needs_review else "; ".join(cc.reasons)
            access = access_metadata(
                [], DEFAULT_SENSITIVITY_TIER, quarantined=True,
                proposed_roles=doc.proposed_roles or doc.roles,
                proposed_scope_all=doc.proposed_scope_all or doc.scope_all,
                proposed_tier=doc.proposed_tier or (doc.tier if not doc.needs_review else None),
                quarantine_reason=reason)
        else:
            access = access_metadata(cc.roles, cc.tier, scope_all=cc.scope_all,
                                     org_wide_approved=doc.org_wide_approved if cc.scope_all else False,
                                     status=doc.status)
        metadata = {
            "doc_id": doc_id, "source": source, "page": chunk.get("page"),
            "section": chunk.get("section"), "ingested_at": ingested_at,
            "classification_method": doc.method,
            "chunk_override": cc.overridden,
            **access,
        }
        enriched.append({
            "id": make_chunk_id(doc_id, chunk["chunk_index"]),
            "text": chunk["text"],
            "metadata": metadata,
        })
    return enriched
