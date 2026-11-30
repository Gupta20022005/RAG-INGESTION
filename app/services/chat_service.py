"""Chat on top of the EXISTING QueryPipeline (no retrieval or generation is re-implemented here).

For every request the principal is rebuilt from the database (roles + clearance as they are NOW), handed to
`QueryPipeline.handle_query_for_user`, and only the chunks that survived the pipeline's filters and
authorization gates are cited. Prior assistant answers are NOT fed back into the prompt: a stored answer
may contain content the user was cleared for at the time but no longer is.
"""

from __future__ import annotations

import uuid
from typing import List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.errors import ApiError, not_found
from app.models import Conversation, Document, Message
from app.services.auth_service import AuthContext
from app.services.document_policy import content_policy
from policy.access import authorize_policy

SNIPPET = 300


def _title(message: str) -> str:
    t = " ".join(message.split())
    return (t[:57] + "...") if len(t) > 60 else t


def get_owned(session: Session, ctx: AuthContext, conversation_id: uuid.UUID) -> Conversation:
    conv = session.get(Conversation, conversation_id)
    if conv is None or conv.user_id != ctx.db_user.id:
        raise not_found("Conversation")        # another employee's conversation is indistinguishable from a missing one
    return conv


def _citations(session: Session, hits: List[dict]) -> List[dict]:
    vids = {h["metadata"]["doc_id"] for h in hits}
    docs = {d.vector_doc_id: d for d in session.scalars(select(Document).where(Document.vector_doc_id.in_(vids)))} if vids else {}
    out, seen = [], set()
    for h in hits:
        m = h["metadata"]
        key = (m["doc_id"], m.get("page"), m.get("section"))
        if key in seen:
            continue
        seen.add(key)
        d = docs.get(m["doc_id"])
        score = h.get("rerank_score") if h.get("rerank_score") is not None else h.get("similarity")
        out.append({"document_id": str(d.id) if d else None, "name": m.get("source"), "page": m.get("page") or None,
                    "section": m.get("section") or None, "tier": m.get("sensitivity_tier"),
                    "score": round(float(score), 4) if score is not None else None, "snippet": (h.get("text") or "")[:SNIPPET]})
    return out


def send_message(session: Session, ctx: AuthContext, pipeline, message: str, conversation_id: Optional[uuid.UUID], *, ip=None, request_id=None):
    conv = get_owned(session, ctx, conversation_id) if conversation_id else None
    try:
        result = pipeline.handle_query_for_user(ctx.principal, message)
    except PermissionError:
        raise ApiError(403, "FORBIDDEN", "You are not permitted to run queries.")
    except Exception:  # noqa: BLE001
        import logging
        logging.getLogger("app.chat").exception("query failed")
        raise ApiError(502, "UPSTREAM_ERROR", "The assistant is temporarily unavailable. Please try again.")
    sources = _citations(session, result.source_chunks)
    if conv is None:
        conv = Conversation(user_id=ctx.db_user.id, title=_title(message))
        session.add(conv)
        session.flush()
    n = session.scalar(select(func.count()).select_from(Message).where(Message.conversation_id == conv.id)) or 0
    user_msg = Message(conversation_id=conv.id, seq=n, role="user", content=message)
    asst_msg = Message(conversation_id=conv.id, seq=n + 1, role="assistant", content=result.answer, sources=sources, degraded=bool(result.degraded))
    session.add_all([user_msg, asst_msg])
    audit.record(session, "chat.query", actor_id=ctx.db_user.id, target_type="conversation", target_id=str(conv.id),
                 details={"sources": [s["document_id"] for s in sources], "chunks": len(result.source_chunks),
                          "degraded": bool(result.degraded), "roles": list(ctx.principal.roles), "clearance": ctx.principal.sensitivity_clearance},
                 ip=ip, request_id=request_id)
    session.commit()
    return conv, user_msg, asst_msg


def _redact_stale_sources(session: Session, ctx: AuthContext, sources: list) -> list:
    """Re-check each stored citation against the user's CURRENT access. A citation the user may no longer read
    loses its name and snippet. (The answer text itself cannot be un-derived — see README, known limitations.)"""
    ids = [uuid.UUID(s["document_id"]) for s in sources if s.get("document_id")]
    docs = {d.id: d for d in session.scalars(select(Document).where(Document.id.in_(ids)))} if ids else {}
    out = []
    for s in sources:
        d = docs.get(uuid.UUID(s["document_id"])) if s.get("document_id") else None
        if d is not None and authorize_policy(ctx.principal, content_policy(d.policy)).allowed:
            out.append(s)
        else:
            out.append({"document_id": None, "name": None, "page": None, "section": None, "tier": None, "score": None,
                        "snippet": None, "redacted": True})
    return out


def serialize_message(m: Message, session: Session, ctx: AuthContext) -> dict:
    return {"id": m.id, "role": m.role, "content": m.content, "created_at": m.created_at, "degraded": m.degraded,
            "sources": _redact_stale_sources(session, ctx, m.sources or []) if m.role == "assistant" else []}


def list_conversations(session: Session, ctx: AuthContext) -> list:
    rows = session.scalars(select(Conversation).where(Conversation.user_id == ctx.db_user.id).order_by(Conversation.updated_at.desc())).all()
    out = []
    for c in rows:
        count = session.scalar(select(func.count()).select_from(Message).where(Message.conversation_id == c.id)) or 0
        out.append({"id": c.id, "title": c.title, "message_count": count, "created_at": c.created_at, "updated_at": c.updated_at})
    return out


def delete_conversation(session: Session, ctx: AuthContext, conv: Conversation) -> None:
    audit.record(session, "conversation.deleted", actor_id=ctx.db_user.id, target_type="conversation", target_id=str(conv.id))
    session.delete(conv)
    session.commit()


def delete_all(session: Session, ctx: AuthContext) -> int:
    rows = session.scalars(select(Conversation).where(Conversation.user_id == ctx.db_user.id)).all()
    for c in rows:
        session.delete(c)
    audit.record(session, "conversation.deleted_all", actor_id=ctx.db_user.id, details={"count": len(rows)})
    session.commit()
    return len(rows)
