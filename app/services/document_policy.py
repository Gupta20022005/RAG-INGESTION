"""
Writes and verifies the DB side of a document's access policy, and projects it onto ChromaDB.

PostgreSQL is authoritative; Chroma metadata is a projection that may be STRICTER than the DB
(chunk-level tightening) but never looser. `verify_document` states that as checkable rules.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

from sqlalchemy.orm import Session

from config import ORGANIZATIONAL_ROLES, POLICY_VERSION, TIER_RANK, role_flag
from ingestion.classify import DocumentClassification
from app.models import ClassificationReview, Document, DocumentPolicy, DocumentPolicyRole
from policy.access import ContentPolicy, parse_chunk_policy


def apply_classification(session: Session, doc: Document, cls: DocumentClassification, *,
                         actor_id: Optional[uuid.UUID] = None, approved_by: Optional[uuid.UUID] = None,
                         uploader_hint_roles: Sequence[str] = (), open_review: bool = True) -> DocumentPolicy:
    """Create/replace the document's policy from a classification. A quarantined classification also
    opens a pending review (once). The org-wide approver is recorded only for a live org-wide scope."""
    pol = doc.policy or DocumentPolicy(document_id=doc.id)
    pol.sensitivity_tier = cls.tier
    pol.scope_all = cls.scope_all
    pol.org_wide_approved = cls.org_wide_approved and cls.scope_all
    pol.org_wide_approved_by = approved_by if pol.org_wide_approved else None
    pol.org_wide_approved_at = datetime.now(timezone.utc) if pol.org_wide_approved else None
    pol.quarantined = cls.needs_review
    pol.classification_status = cls.status
    pol.classification_method = cls.method
    pol.confidence = cls.confidence
    pol.reason = cls.reason
    pol.proposed_roles = list(cls.proposed_roles)
    pol.proposed_scope_all = cls.proposed_scope_all
    pol.proposed_tier = cls.proposed_tier
    pol.policy_version = POLICY_VERSION
    pol.updated_by = actor_id
    pol.role_links = [DocumentPolicyRole(document_id=doc.id, role_name=r) for r in cls.roles]
    doc.policy = pol
    if cls.needs_review and open_review:
        session.add(ClassificationReview(
            document_id=doc.id, status="pending", reason=cls.reason, proposed_roles=list(cls.proposed_roles),
            proposed_scope_all=cls.proposed_scope_all, proposed_tier=cls.proposed_tier,
            uploader_hint_roles=list(uploader_hint_roles)))
    return pol


def content_policy(pol: Optional[DocumentPolicy]) -> Optional[ContentPolicy]:
    """DB policy -> the SAME ContentPolicy type the retrieval layer evaluates (one rule, two stores)."""
    if pol is None:
        return None
    return ContentPolicy(frozenset(pol.roles), pol.scope_all, pol.org_wide_approved, pol.sensitivity_tier,
                         pol.quarantined, pol.classification_status)


def verify_document(pol: Optional[DocumentPolicy], chunk_metadatas: Sequence[Dict]) -> List[str]:
    """Discrepancies between the authoritative policy and the vector projection. Empty list == agree.

    Rules: every chunk has current, valid metadata; no chunk grants a role the document does not;
    no chunk is below the document's tier; org-wide scope matches; a quarantined document has only
    quarantined chunks."""
    problems: List[str] = []
    if pol is None:
        return ["document has no policy row"]
    if not chunk_metadatas:
        return ["no chunks in the vector store"]
    doc_roles, doc_rank = set(pol.roles), TIER_RANK[pol.sensitivity_tier]
    for i, m in enumerate(chunk_metadatas):
        cp = parse_chunk_policy(m)
        if cp is None:
            problems.append(f"chunk {i}: malformed/legacy metadata")
            continue
        if pol.quarantined and not cp.quarantined:
            problems.append(f"chunk {i}: live in vector store but document is quarantined")
        if cp.quarantined:
            continue                                   # stricter than the document: always acceptable
        if not (cp.roles <= doc_roles):
            problems.append(f"chunk {i}: roles {sorted(cp.roles - doc_roles)} not granted by the document policy")
        if cp.rank < doc_rank:
            problems.append(f"chunk {i}: tier {cp.tier} is below the document tier {pol.sensitivity_tier}")
        if cp.scope_all and not (pol.scope_all and pol.org_wide_approved):
            problems.append(f"chunk {i}: org-wide in the vector store but not approved org-wide in the database")
    return problems


def project_to_vector_store(vector_store, vector_doc_id: str, cls: DocumentClassification, chunk_texts_by_id: Dict[str, str]) -> int:
    """Re-derive every chunk's access metadata from `cls` (chunk-level validation included) and write it,
    leaving text and embeddings untouched. Returns chunks updated."""
    from ingestion.metadata import access_metadata
    from ingestion.classify import validate_chunk
    from config import DEFAULT_SENSITIVITY_TIER
    rows = vector_store.get_by_doc_id(vector_doc_id)
    ids, metas = [], []
    for r in rows:
        m = dict(r["metadata"])
        cc = validate_chunk(r["text"], cls)
        if cc.quarantined:
            acc = access_metadata([], DEFAULT_SENSITIVITY_TIER, quarantined=True, proposed_roles=cls.proposed_roles or cls.roles,
                                  proposed_scope_all=cls.proposed_scope_all or cls.scope_all,
                                  proposed_tier=cls.proposed_tier, quarantine_reason=cls.reason if cls.needs_review else "; ".join(cc.reasons))
        else:
            acc = access_metadata(cc.roles, cc.tier, scope_all=cc.scope_all,
                                  org_wide_approved=cls.org_wide_approved if cc.scope_all else False, status=cls.status)
        m.update(acc)
        m["classification_method"] = cls.method
        m["chunk_override"] = cc.overridden
        ids.append(r["id"])
        metas.append(m)
    vector_store.update_metadata(ids, metas)
    return len(ids)
