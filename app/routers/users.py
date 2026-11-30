from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.deps import client_ip, get_auth, get_db, get_settings, request_id, require_permission
from app.errors import forbidden
from app.permissions import USERS_MANAGE
from app.schemas import CreateUserIn, UpdateUserIn, UserOut
from app.services import user_service as svc
from app.services.auth_service import AuthContext
from app.settings import Settings

router = APIRouter(prefix="/api/users", tags=["users"])
_out = lambda u: UserOut(**svc.serialize(u))


@router.get("")
def list_users(q: Optional[str] = None, role: Optional[str] = None, active: Optional[bool] = None, page: int = Query(1, ge=1),
               page_size: int = Query(50, ge=1, le=200), ctx: AuthContext = Depends(require_permission(USERS_MANAGE)), db: Session = Depends(get_db)):
    rows, total = svc.list_users(db, q=q, role=role, active=active, page=page, page_size=page_size)
    return {"items": [_out(u) for u in rows], "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=201, response_model=UserOut)
def create_user(body: CreateUserIn, request: Request, ctx: AuthContext = Depends(require_permission(USERS_MANAGE)),
                db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    u = svc.create_user(db, s, ctx, email=str(body.email), name=body.name, department=body.department, roles=list(body.roles),
                        clearance=body.sensitivity_clearance, temporary_password=body.temporary_password,
                        ip=client_ip(request), request_id=request_id(request))
    return _out(u)


@router.get("/{user_id}", response_model=UserOut)
def get_user(user_id: uuid.UUID, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    if user_id != ctx.db_user.id and USERS_MANAGE not in ctx.permissions:
        raise forbidden()                       # an employee may read only their own record
    return _out(svc.get_or_404(db, user_id))


@router.patch("/{user_id}", response_model=UserOut)
def patch_user(user_id: uuid.UUID, body: UpdateUserIn, request: Request, ctx: AuthContext = Depends(require_permission(USERS_MANAGE)),
               db: Session = Depends(get_db)):
    target = svc.get_or_404(db, user_id)
    u = svc.update_user(db, ctx, target, email=str(body.email) if body.email else None, name=body.name, department=body.department,
                        roles=list(body.roles) if body.roles is not None else None, clearance=body.sensitivity_clearance,
                        fields_set=set(body.model_fields_set), ip=client_ip(request), request_id=request_id(request))
    return _out(u)


@router.delete("/{user_id}", response_model=UserOut)
def deactivate(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require_permission(USERS_MANAGE)), db: Session = Depends(get_db)):
    return _out(svc.deactivate_user(db, ctx, svc.get_or_404(db, user_id), ip=client_ip(request), request_id=request_id(request)))


@router.post("/{user_id}/reactivate", response_model=UserOut)
def reactivate(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require_permission(USERS_MANAGE)), db: Session = Depends(get_db)):
    return _out(svc.reactivate_user(db, ctx, svc.get_or_404(db, user_id), ip=client_ip(request), request_id=request_id(request)))
