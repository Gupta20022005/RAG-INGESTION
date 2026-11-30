from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.deps import client_ip, get_auth, get_db, request_id
from app.schemas import ChatIn
from app.services import chat_service as svc
from app.services.auth_service import AuthContext

router = APIRouter(prefix="/api", tags=["chat"])


@router.post("/chat")
def chat(body: ChatIn, request: Request, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    """Request body carries ONLY the message (and an optional conversation id). Roles, clearance and identity are
    never read from it: unknown fields are rejected, and the principal is rebuilt from the database."""
    conv, user_msg, asst = svc.send_message(db, ctx, request.app.state.query_pipeline(), body.message, body.conversation_id,
                                            ip=client_ip(request), request_id=request_id(request))
    return {"conversation_id": conv.id, "title": conv.title, "user_message": svc.serialize_message(user_msg, db, ctx),
            "assistant_message": svc.serialize_message(asst, db, ctx)}


@router.get("/conversations")
def list_conversations(ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return {"items": svc.list_conversations(db, ctx)}


@router.get("/conversations/{conversation_id}")
def get_conversation(conversation_id: uuid.UUID, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    c = svc.get_owned(db, ctx, conversation_id)
    return {"id": c.id, "title": c.title, "created_at": c.created_at, "updated_at": c.updated_at,
            "messages": [svc.serialize_message(m, db, ctx) for m in c.messages]}


@router.delete("/conversations/{conversation_id}", status_code=204)
def delete_conversation(conversation_id: uuid.UUID, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    svc.delete_conversation(db, ctx, svc.get_owned(db, ctx, conversation_id))
    return Response(status_code=204)


@router.delete("/conversations")
def delete_all(ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return {"deleted": svc.delete_all(db, ctx)}
