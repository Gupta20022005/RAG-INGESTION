from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Query, Request, UploadFile
from sqlalchemy.orm import Session

from app.deps import client_ip, get_auth, get_db, get_settings, request_id, require_permission
from app.errors import bad_request
from app.permissions import DOCUMENTS_APPROVE_ORG_WIDE, DOCUMENTS_REVIEW
from app.schemas import PolicyIn
from app.services import document_service as svc
from app.services.auth_service import AuthContext
from app.settings import Settings

router = APIRouter(prefix="/api/documents", tags=["documents"])


@router.post("/upload", status_code=202)
def upload(request: Request, background: BackgroundTasks, file: UploadFile = File(...), declared_scope: Optional[str] = Form(None),
           ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    """Any authenticated employee may upload. The uploader's identity decides NOTHING about who can read the result."""
    if declared_scope not in (None, "", "all"):
        raise bad_request("declared_scope must be empty or 'all'.", "INVALID_SCOPE")
    declared = declared_scope or None
    cl = request.headers.get("content-length")
    up = svc.store_upload(s, file.filename or "", file.file, int(cl) if cl and cl.isdigit() else None)
    doc = svc.create_document(db, ctx, up, file.filename or "document", file.content_type, declared, ip=client_ip(request), request_id=request_id(request))
    approved = declared == "all" and DOCUMENTS_APPROVE_ORG_WIDE in ctx.permissions       # explicit declaration AND an authorised approver
    background.add_task(svc.process_document, request.app.state.session_factory, request.app.state.ingestion_factory, doc.id,
                        declared_scope=declared, org_wide_approved=approved, approver_id=ctx.db_user.id if approved else None,
                        uploader_roles=list(ctx.principal.roles))
    return svc.serialize(doc, "status")


@router.get("")
def list_documents(scope: str = Query("authorized", pattern="^(authorized|mine|review)$"), q: Optional[str] = None, status: Optional[str] = None,
                   page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200), ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    rows, total = svc.list_documents(db, ctx, scope=scope, q=q, status=status, page=page, page_size=page_size)
    return {"items": [svc.serialize(d, v) for d, v in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/{document_id}")
def get_document(document_id: uuid.UUID, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    doc, vis = svc.get_visible(db, ctx, document_id)
    return svc.serialize(doc, vis)


@router.get("/{document_id}/status")
def get_status(document_id: uuid.UUID, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    doc, _ = svc.get_visible(db, ctx, document_id)
    return {"id": doc.id, "status": doc.status, "status_detail": doc.status_detail, "chunk_count": doc.chunk_count, "updated_at": doc.updated_at}


@router.delete("/{document_id}", status_code=204)
def delete(document_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    doc, _ = svc.get_visible(db, ctx, document_id)
    svc.delete_document(db, ctx, request.app.state.vector_store(), doc, ip=client_ip(request), request_id=request_id(request))


@router.put("/{document_id}/policy")
def put_policy(document_id: uuid.UUID, body: PolicyIn, request: Request, ctx: AuthContext = Depends(require_permission(DOCUMENTS_REVIEW)),
               db: Session = Depends(get_db)):
    """A reviewer / authorised administrator manually assigns scope. Audited with before and after."""
    doc, _ = svc.get_visible(db, ctx, document_id)
    svc.set_policy(db, ctx, request.app.state.vector_store(), doc, roles=list(body.roles), scope_all=body.scope_all, tier=body.sensitivity_tier,
                   note=body.note, ip=client_ip(request), request_id=request_id(request))
    return svc.serialize(doc, "full")
