"""Document upload, background processing (existing IngestionPipeline), authorization-aware reads, and
reviewer policy decisions.

Principles
----------
* Uploader identity NEVER determines access. The uploader's roles are stored only as a *hint* on the
  review record. A document is born deny-all (quarantined) and becomes readable only when the
  classifier's result is accepted or a reviewer decides.
* Org-wide ("all") needs an explicit `declared_scope="all"` AND an uploader who holds
  `documents:approve_org_wide`; otherwise it is quarantined with the proposal recorded.
* Files are stored under a server-generated name outside any web root; the user's file name is
  metadata only (sanitised for display) and never touches the filesystem path.
"""

from __future__ import annotations

import csv
import io
import logging
import os
import re
import uuid
import zipfile
from dataclasses import dataclass
from typing import List, Optional, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.errors import ApiError, bad_request, forbidden, not_found
from app.models import ClassificationReview, Document, DocumentPolicy, User as DBUser, utcnow
from app.permissions import DOCUMENTS_APPROVE_ORG_WIDE, DOCUMENTS_DELETE, DOCUMENTS_REVIEW
from app.services.auth_service import AuthContext
from app.services.document_policy import apply_classification, content_policy, project_to_vector_store
from app.settings import Settings
from config import DEFAULT_SENSITIVITY_TIER
from ingestion.classify import DocumentClassification
from ingestion.metadata import classification_from_assignment
from policy.access import PolicyViolation, authorize_policy, validate_access_state
from query.auth import User as Principal

logger = logging.getLogger("app.documents")
ALLOWED_EXTENSIONS = {".pdf", ".docx", ".txt", ".csv"}
_SAFE_NAME = re.compile(r"[^A-Za-z0-9 ._()\-\[\]]+")


# ---------------------------------------------------------------------------
# Upload validation
# ---------------------------------------------------------------------------
def sanitize_display_name(name: str) -> str:
    base = os.path.basename((name or "").replace("\\", "/")).strip()
    base = _SAFE_NAME.sub("_", base).lstrip(".")[:200]
    return base or "document"


def validate_content(ext: str, head: bytes, full: bytes) -> None:
    """Content must match the claimed type. Extension alone proves nothing."""
    if ext == ".pdf":
        if not head.startswith(b"%PDF-"):
            raise bad_request("File content is not a valid PDF.", "INVALID_FILE")
    elif ext == ".docx":
        if not head.startswith(b"PK\x03\x04"):
            raise bad_request("File content is not a valid DOCX.", "INVALID_FILE")
        try:
            with zipfile.ZipFile(io.BytesIO(full)) as z:
                if "word/document.xml" not in z.namelist():
                    raise bad_request("File content is not a valid DOCX.", "INVALID_FILE")
                if sum(i.file_size for i in z.infolist()) > 200 * 1024 * 1024:       # zip-bomb guard
                    raise bad_request("File expands to an unreasonable size.", "INVALID_FILE")
        except zipfile.BadZipFile:
            raise bad_request("File content is not a valid DOCX.", "INVALID_FILE")
    elif ext in (".txt", ".csv"):
        if b"\x00" in full[:8192]:
            raise bad_request("File does not look like text.", "INVALID_FILE")
        sample = full[:65536]
        try:
            sample.decode("utf-8")
        except UnicodeDecodeError as e:
            truncated_tail = len(full) > 65536 and e.start >= len(sample) - 4      # a multibyte char cut by the sample edge
            if not truncated_tail:
                raise bad_request("Text files must be UTF-8 encoded.", "INVALID_FILE")
        if ext == ".csv":
            try:
                rows = list(csv.reader(io.StringIO(full[:65536].decode("utf-8", errors="ignore"))))
            except csv.Error:
                raise bad_request("File is not valid CSV.", "INVALID_FILE")
            if not rows:
                raise bad_request("CSV file is empty.", "INVALID_FILE")
    if len(full) == 0:
        raise bad_request("File is empty.", "INVALID_FILE")


@dataclass
class StoredUpload:
    path: str
    size: int
    sha256: str
    ext: str


def store_upload(settings: Settings, filename: str, stream, content_length_hint: Optional[int]) -> StoredUpload:
    import hashlib
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ApiError(415, "UNSUPPORTED_TYPE", f"Unsupported file type. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}.")
    if content_length_hint is not None and content_length_hint > settings.max_upload_bytes + 4096:
        raise ApiError(413, "FILE_TOO_LARGE", "File is too large.")
    os.makedirs(settings.upload_dir, exist_ok=True)
    chunks, size, h = [], 0, hashlib.sha256()
    while True:
        block = stream.read(1024 * 1024)
        if not block:
            break
        size += len(block)
        if size > settings.max_upload_bytes:               # enforced while streaming; the header is not trusted
            raise ApiError(413, "FILE_TOO_LARGE", "File is too large.")
        h.update(block)
        chunks.append(block)
    data = b"".join(chunks)
    validate_content(ext, data[:16], data)
    path = os.path.join(settings.upload_dir, f"{uuid.uuid4().hex}{ext}")           # server-generated; never from user input
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return StoredUpload(path, size, h.hexdigest(), ext)


# ---------------------------------------------------------------------------
# Create + process
# ---------------------------------------------------------------------------
def create_document(session: Session, ctx: AuthContext, up: StoredUpload, display_name: str, content_type: Optional[str],
                    declared_scope: Optional[str], *, ip=None, request_id=None) -> Document:
    doc_id = uuid.uuid4()
    doc = Document(id=doc_id, vector_doc_id=doc_id.hex, display_name=sanitize_display_name(display_name), stored_path=up.path,
                   file_type=up.ext.lstrip("."), content_type=(content_type or "")[:120] or None, size_bytes=up.size,
                   sha256=up.sha256, uploader_id=ctx.db_user.id, origin="upload", status="UPLOADED")
    session.add(doc)
    session.flush()
    # Born DENY-ALL: until processing finishes and the result is accepted, nobody can read it.
    pol = DocumentPolicy(document_id=doc.id, sensitivity_tier=DEFAULT_SENSITIVITY_TIER, quarantined=True,
                         classification_status="needs_review", classification_method="default",
                         reason="awaiting classification", proposed_roles=[], proposed_scope_all=declared_scope == "all")
    doc.policy = pol
    audit.record(session, "document.uploaded", actor_id=ctx.db_user.id, target_type="document", target_id=str(doc.id),
                 details={"name": doc.display_name, "type": doc.file_type, "size": up.size, "declared_scope": declared_scope},
                 ip=ip, request_id=request_id)
    session.commit()
    return doc


def _set_status(session: Session, doc: Document, status: str, detail: Optional[str] = None) -> None:
    doc.status, doc.status_detail = status, detail
    session.commit()


def process_document(session_factory, ingestion_factory, document_id: uuid.UUID, *, declared_scope: Optional[str],
                     org_wide_approved: bool, approver_id: Optional[uuid.UUID], uploader_roles: Sequence[str]) -> None:
    """Runs in a background task with its OWN session. Never raises: failures become status FAILED."""
    session = session_factory()
    try:
        doc = session.get(Document, document_id)
        if doc is None:
            return
        pipeline = ingestion_factory()

        def on_stage(stage: str) -> None:
            _set_status(session, doc, stage)

        try:
            outcome = pipeline.ingest_document(doc.stored_path, doc_id=doc.vector_doc_id, display_name=doc.display_name,
                                               on_stage=on_stage, declared_scope=declared_scope, org_wide_approved=org_wide_approved)
        except Exception as e:  # noqa: BLE001
            logger.exception("processing failed for %s", document_id)
            try:
                pipeline.vector_store.delete_by_doc_id(doc.vector_doc_id)          # no half-indexed leftovers
            except Exception:  # noqa: BLE001
                pass
            session.rollback()
            doc = session.get(Document, document_id)
            reason = "The document could not be processed." if not isinstance(e, ValueError) else str(e)[:200]
            _set_status(session, doc, "FAILED", reason)
            audit.record(session, "document.processing_failed", actor_id=doc.uploader_id, target_type="document", target_id=str(doc.id),
                         details={"error": type(e).__name__})
            session.commit()
            return
        cls = outcome.classification
        apply_classification(session, doc, cls, actor_id=None, approved_by=approver_id if cls.scope_all else None,
                             uploader_hint_roles=uploader_roles, open_review=True)
        doc.chunk_count, doc.quarantined_chunk_count = outcome.chunk_count, outcome.quarantined_chunks
        if outcome.quarantined_chunks and not cls.needs_review:
            session.add(ClassificationReview(
                document_id=doc.id, status="pending", reason=f"{outcome.quarantined_chunks} chunk(s) quarantined: sensitive content in an "
                "org-wide document", proposed_roles=[], proposed_scope_all=cls.scope_all, proposed_tier=None,
                uploader_hint_roles=list(uploader_roles)))
        doc.status = "NEEDS_REVIEW" if outcome.needs_review else "COMPLETED"
        doc.status_detail = cls.reason if outcome.needs_review else None
        audit.record(session, "document.processed", actor_id=doc.uploader_id, target_type="document", target_id=str(doc.id),
                     details={"status": doc.status, "method": cls.method, "quarantined": cls.needs_review, "tier": cls.tier,
                              "roles": cls.roles, "scope_all": cls.scope_all, "quarantined_chunks": outcome.quarantined_chunks})
        session.commit()
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Reads (authorization-aware)
# ---------------------------------------------------------------------------
def _principal(ctx: AuthContext) -> Principal:
    return ctx.principal


def can_read_content(ctx: AuthContext, doc: Document) -> bool:
    return authorize_policy(ctx.principal, content_policy(doc.policy)).allowed


def visibility(ctx: AuthContext, doc: Document) -> Optional[str]:
    """'full' (authorized or reviewer) | 'status' (own upload or deletion admin; no policy detail) | None."""
    if DOCUMENTS_REVIEW in ctx.permissions or can_read_content(ctx, doc):
        return "full"
    is_owner = doc.uploader_id is not None and doc.uploader_id == ctx.db_user.id
    if is_owner or DOCUMENTS_DELETE in ctx.permissions:
        return "status"
    return None


def get_visible(session: Session, ctx: AuthContext, document_id: uuid.UUID):
    doc = session.get(Document, document_id)
    vis = visibility(ctx, doc) if doc else None
    if vis is None:
        raise not_found("Document")            # same answer whether it does not exist or is not yours to see
    return doc, vis


def list_documents(session: Session, ctx: AuthContext, *, scope: str = "authorized", q: Optional[str] = None,
                   status: Optional[str] = None, page: int = 1, page_size: int = 50):
    stmt = select(Document).order_by(Document.created_at.desc())
    if status:
        stmt = stmt.where(Document.status == status)
    docs = session.scalars(stmt).all()
    if scope == "review":
        if DOCUMENTS_REVIEW not in ctx.permissions:
            raise forbidden("Document review permission required.", "INSUFFICIENT_PERMISSION")
        visible = [(d, "full") for d in docs]
    elif scope == "mine":
        visible = [(d, "status") for d in docs if d.uploader_id == ctx.db_user.id]
    else:
        visible = [(d, vis) for d in docs if (vis := visibility(ctx, d)) is not None]
    if q:
        visible = [(d, v) for d, v in visible if q.lower() in d.display_name.lower()]
    total = len(visible)
    start = (max(page, 1) - 1) * page_size
    return visible[start:start + page_size], total


def serialize(doc: Document, vis: str) -> dict:
    base = {"id": doc.id, "name": doc.display_name, "file_type": doc.file_type, "size_bytes": doc.size_bytes, "status": doc.status,
            "status_detail": doc.status_detail if vis == "status" or doc.status == "FAILED" else None,
            "chunk_count": doc.chunk_count, "uploader_id": doc.uploader_id, "origin": doc.origin, "created_at": doc.created_at,
            "updated_at": doc.updated_at}
    if vis == "full" and doc.policy is not None:
        p = doc.policy
        base["policy"] = {"roles": p.roles, "scope_all": p.scope_all, "org_wide_approved": p.org_wide_approved,
                          "sensitivity_tier": p.sensitivity_tier, "quarantined": p.quarantined, "classification_status": p.classification_status,
                          "classification_method": p.classification_method}
    return base


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------
def delete_document(session: Session, ctx: AuthContext, vector_store, doc: Document, *, ip=None, request_id=None) -> None:
    is_owner = doc.uploader_id is not None and doc.uploader_id == ctx.db_user.id
    if not (is_owner or DOCUMENTS_REVIEW in ctx.permissions or DOCUMENTS_DELETE in ctx.permissions):
        raise not_found("Document")
    vector_store.delete_by_doc_id(doc.vector_doc_id)
    for path in (doc.stored_path,):
        if path and os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                logger.warning("could not remove %s", path)
    audit.record(session, "document.deleted", actor_id=ctx.db_user.id, target_type="document", target_id=str(doc.id),
                 details={"name": doc.display_name,
                          "by": "owner" if is_owner else "hr" if DOCUMENTS_DELETE in ctx.permissions else "reviewer"},
                 ip=ip, request_id=request_id)
    session.delete(doc)
    session.commit()


# ---------------------------------------------------------------------------
# Reviewer decisions
# ---------------------------------------------------------------------------
def set_policy(session: Session, ctx: AuthContext, vector_store, doc: Document, *, roles: Sequence[str], scope_all: bool,
               tier: str, note: Optional[str], review: Optional[ClassificationReview] = None, ip=None, request_id=None) -> Document:
    """A human decision. Invalid combinations are REJECTED (400) rather than quarantined: the reviewer is
    told what is wrong. Org-wide additionally needs `documents:approve_org_wide`."""
    if DOCUMENTS_REVIEW not in ctx.permissions:
        raise forbidden("Document review permission required.", "INSUFFICIENT_PERMISSION")
    if scope_all and DOCUMENTS_APPROVE_ORG_WIDE not in ctx.permissions:
        raise forbidden("Approving org-wide access requires the org-wide approval permission.", "ORG_WIDE_APPROVAL_REQUIRED")
    try:
        validate_access_state(list(roles), tier, scope_all=scope_all, org_wide_approved=scope_all)
    except PolicyViolation as e:
        raise bad_request(str(e), "INVALID_POLICY")
    cls = classification_from_assignment(["all"] if scope_all else list(roles), tier, org_wide_approved=scope_all, method="manual")
    if cls.needs_review:                                   # defence in depth: the builder disagreed with the validator
        raise bad_request(cls.reason, "INVALID_POLICY")
    before = serialize(doc, "full").get("policy")
    apply_classification(session, doc, cls, actor_id=ctx.db_user.id, approved_by=ctx.db_user.id if scope_all else None, open_review=False)
    updated = project_to_vector_store(vector_store, doc.vector_doc_id, cls, {})
    # chunk-level validation may have re-quarantined chunks (e.g. SSN in an org-wide document): reflect that honestly
    quarantined_now = sum(1 for c in vector_store.get_by_doc_id(doc.vector_doc_id) if c["metadata"]["quarantined"])
    doc.quarantined_chunk_count = quarantined_now
    doc.status = "NEEDS_REVIEW" if quarantined_now else "COMPLETED"
    doc.status_detail = None
    for r in session.scalars(select(ClassificationReview).where(ClassificationReview.document_id == doc.id, ClassificationReview.status == "pending")):
        # a document-level policy decision resolves every pending review for that document
        r.status, r.resolved_by, r.resolved_at, r.note = "resolved", ctx.db_user.id, utcnow(), note
        r.resolution = {"roles": list(roles), "scope_all": scope_all, "tier": tier}
    audit.record(session, "document.policy_set", actor_id=ctx.db_user.id, target_type="document", target_id=str(doc.id),
                 details={"before": before, "after": {"roles": list(roles), "scope_all": scope_all, "tier": tier},
                          "chunks_updated": updated, "chunks_still_quarantined": quarantined_now, "note": note}, ip=ip, request_id=request_id)
    session.commit()
    return doc
