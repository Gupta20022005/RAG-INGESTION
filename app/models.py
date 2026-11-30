"""
Authoritative relational model. PostgreSQL is the source of truth for identity, permissions,
document records and policy; ChromaDB stores chunk text, embeddings and a *projection* of the
policy that is checked against it (migration/verify, services/document_service).

Structural guards (so a service bug cannot persist an illegal state):
  * `roles` holds exactly the six departments and nothing else; user_roles and
    document_policy_roles are foreign keys into it => the 'all' pseudo-role cannot be assigned
    to an employee (or stored as a document role) at all.
  * CHECK constraints on document_policies encode: all => approved and <= INTERNAL; quarantined =>
    RESTRICTED, not org-wide, not approved.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (JSON, BigInteger, Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index,
                        Integer, String, Text, UniqueConstraint, Uuid)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base
from app.permissions import ALL_PERMISSIONS
from config import ORGANIZATIONAL_ROLES, SENSITIVITY_TIERS

DOCUMENT_STATUSES = ["UPLOADED", "EXTRACTING", "CHUNKING", "CLASSIFYING", "EMBEDDING", "INDEXING",
                     "NEEDS_REVIEW", "COMPLETED", "FAILED"]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _in(col: str, values) -> str:
    return f"{col} IN ({', '.join(repr(v) for v in values)})"


class Role(Base):
    __tablename__ = "roles"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(String(200), default="")
    __table_args__ = (CheckConstraint(_in("name", ORGANIZATIONAL_ROLES), name="ck_roles_name_valid"),)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    department: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # An administrator-issued temporary credential is only good for changing the password.
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    # Stored separately from roles; never derived from them.
    sensitivity_clearance: Mapped[str] = mapped_column(String(16), default="internal")
    clearance_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    clearance_updated_by: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    password_changed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    deactivated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    role_links: Mapped[List["UserRole"]] = relationship(
        "UserRole", foreign_keys="UserRole.user_id", cascade="all, delete-orphan", lazy="selectin")
    permission_links: Mapped[List["UserPermission"]] = relationship(
        "UserPermission", foreign_keys="UserPermission.user_id", cascade="all, delete-orphan", lazy="selectin")

    __table_args__ = (CheckConstraint(_in("sensitivity_clearance", SENSITIVITY_TIERS), name="ck_users_clearance_valid"),)

    @property
    def roles(self) -> List[str]:
        return sorted(link.role_name for link in self.role_links)

    @property
    def explicit_permissions(self) -> List[str]:
        return sorted(link.permission for link in self.permission_links)


class UserRole(Base):
    __tablename__ = "user_roles"
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role_name: Mapped[str] = mapped_column(String(32), ForeignKey("roles.name"), primary_key=True)
    granted_by: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UserPermission(Base):
    __tablename__ = "user_permissions"
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    permission: Mapped[str] = mapped_column(String(40), primary_key=True)
    granted_by: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (CheckConstraint(_in("permission", sorted(ALL_PERMISSIONS)), name="ck_user_permissions_valid"),)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True)
    family_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)       # one login = one family; reuse revokes the family
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)      # SHA-256 of the opaque token; the token itself is never stored
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    replaced_by: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    vector_doc_id: Mapped[str] = mapped_column(String(64), unique=True)   # doc_id used in ChromaDB metadata
    display_name: Mapped[str] = mapped_column(String(255))
    stored_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)   # server-generated; never user-controlled
    file_type: Mapped[str] = mapped_column(String(8))
    content_type: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    uploader_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    origin: Mapped[str] = mapped_column(String(24), default="upload")     # upload | legacy_import | filesystem
    status: Mapped[str] = mapped_column(String(16), default="UPLOADED", index=True)
    status_detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    chunk_count: Mapped[int] = mapped_column(Integer, default=0)
    quarantined_chunk_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    policy: Mapped[Optional["DocumentPolicy"]] = relationship("DocumentPolicy", uselist=False, cascade="all, delete-orphan", lazy="selectin")
    __table_args__ = (CheckConstraint(_in("status", DOCUMENT_STATUSES), name="ck_documents_status_valid"),)


class DocumentPolicyRole(Base):
    __tablename__ = "document_policy_roles"
    document_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("document_policies.document_id", ondelete="CASCADE"), primary_key=True)
    role_name: Mapped[str] = mapped_column(String(32), ForeignKey("roles.name"), primary_key=True)   # departments only; 'all' is not a row here


class DocumentPolicy(Base):
    """Document-level access policy (the chunk-level metadata in Chroma may be stricter, never looser)."""
    __tablename__ = "document_policies"
    document_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True)
    sensitivity_tier: Mapped[str] = mapped_column(String(16), default="restricted")
    scope_all: Mapped[bool] = mapped_column(Boolean, default=False)
    org_wide_approved: Mapped[bool] = mapped_column(Boolean, default=False)
    org_wide_approved_by: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    org_wide_approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=True)       # default deny
    classification_status: Mapped[str] = mapped_column(String(16), default="needs_review")
    classification_method: Mapped[str] = mapped_column(String(24), default="default")
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    proposed_roles: Mapped[list] = mapped_column(JSON, default=list)       # reviewer information only
    proposed_scope_all: Mapped[bool] = mapped_column(Boolean, default=False)
    proposed_tier: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    policy_version: Mapped[int] = mapped_column(Integer, default=2)
    updated_by: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    role_links: Mapped[List[DocumentPolicyRole]] = relationship(DocumentPolicyRole, cascade="all, delete-orphan", lazy="selectin")

    @property
    def roles(self) -> List[str]:
        return sorted(link.role_name for link in self.role_links)

    __table_args__ = (
        CheckConstraint(_in("sensitivity_tier", SENSITIVITY_TIERS), name="ck_policy_tier_valid"),
        CheckConstraint("NOT scope_all OR (org_wide_approved AND sensitivity_tier IN ('public','internal'))", name="ck_policy_all_approved_and_low_tier"),
        CheckConstraint("(NOT org_wide_approved) OR scope_all", name="ck_policy_approval_requires_all_scope"),
        CheckConstraint("NOT quarantined OR (sensitivity_tier = 'restricted' AND NOT scope_all AND NOT org_wide_approved)", name="ck_policy_quarantine_is_deny_all"),
        CheckConstraint(_in("classification_status", ["classified", "reclassified", "manual", "needs_review"]), name="ck_policy_status_valid"),
        CheckConstraint("quarantined = (classification_status = 'needs_review')", name="ck_policy_status_matches_quarantine"),
    )


class ClassificationReview(Base):
    __tablename__ = "classification_reviews"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    document_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(12), default="pending", index=True)      # pending | resolved
    reason: Mapped[str] = mapped_column(Text, default="")
    proposed_roles: Mapped[list] = mapped_column(JSON, default=list)
    proposed_scope_all: Mapped[bool] = mapped_column(Boolean, default=False)
    proposed_tier: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    uploader_hint_roles: Mapped[list] = mapped_column(JSON, default=list)   # the uploader's roles: a HINT, never a grant
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_by: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    __table_args__ = (CheckConstraint(_in("status", ["pending", "resolved"]), name="ck_reviews_status_valid"),)


class Conversation(Base):
    __tablename__ = "conversations"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(200), default="New conversation")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    messages: Mapped[List["Message"]] = relationship("Message", cascade="all, delete-orphan", order_by="Message.created_at, Message.seq")


class Message(Base):
    __tablename__ = "messages"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    seq: Mapped[int] = mapped_column(Integer, default=0)
    conversation_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("conversations.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(12))
    content: Mapped[str] = mapped_column(Text)
    sources: Mapped[list] = mapped_column(JSON, default=list)
    degraded: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (CheckConstraint(_in("role", ["user", "assistant"]), name="ck_messages_role_valid"),)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, nullable=True, index=True)   # no FK: the log outlives users
    action: Mapped[str] = mapped_column(String(64), index=True)
    target_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    target_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    request_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
