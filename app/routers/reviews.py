from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import client_ip, get_db, request_id, require_permission
from app.errors import bad_request, not_found
from app.models import ClassificationReview, Document
from app.permissions import DOCUMENTS_REVIEW
from app.schemas import PolicyIn
from app.services import document_service as svc
from app.services.auth_service import AuthContext

router = APIRouter(prefix="/api/reviews", tags=["reviews"])


def _ser(r: ClassificationReview, doc: Optional[Document]) -> dict:
    return {"id": r.id, "document_id": r.document_id, "document_name": doc.display_name if doc else None, "status": r.status, "reason": r.reason,
            "proposed_roles": r.proposed_roles, "proposed_scope_all": r.proposed_scope_all, "proposed_tier": r.proposed_tier,
            "uploader_hint_roles": r.uploader_hint_roles, "created_at": r.created_at, "resolved_at": r.resolved_at, "resolution": r.resolution}


@router.get("")
def list_reviews(status: str = Query("pending", pattern="^(pending|resolved)$"), ctx: AuthContext = Depends(require_permission(DOCUMENTS_REVIEW)),
                 db: Session = Depends(get_db)):
    rows = db.scalars(select(ClassificationReview).where(ClassificationReview.status == status).order_by(ClassificationReview.created_at)).all()
    return {"items": [_ser(r, db.get(Document, r.document_id)) for r in rows], "total": len(rows)}


@router.post("/{review_id}/resolve")
def resolve(review_id: uuid.UUID, body: PolicyIn, request: Request, ctx: AuthContext = Depends(require_permission(DOCUMENTS_REVIEW)),
            db: Session = Depends(get_db)):
    r = db.get(ClassificationReview, review_id)
    if r is None:
        raise not_found("Review")
    if r.status != "pending":
        raise bad_request("This review has already been resolved.", "ALREADY_RESOLVED")
    doc = db.get(Document, r.document_id)
    svc.set_policy(db, ctx, request.app.state.vector_store(), doc, roles=list(body.roles), scope_all=body.scope_all,
                   tier=body.sensitivity_tier, note=body.note, review=r, ip=client_ip(request), request_id=request_id(request))
    db.refresh(r)
    return _ser(r, doc)
