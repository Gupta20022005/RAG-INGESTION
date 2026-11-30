"""Employee management. Separation of duties is enforced HERE, in the backend:

  * `users:manage` and `clearance:assign` (HR by default) administer employees and assign clearances
    up to CONFIDENTIAL, but confer NO document access;
  * nobody may change their own roles, clearance or status (no self-escalation);
  * clearance changes need `clearance:assign`; granting RESTRICTED needs the elevated
    `clearance:assign_restricted`; CONFIDENTIAL and above is never granted at account creation
    without those permissions;
  * administrative permissions are NOT editable through the API at all (see app/cli.py);
  * every role / clearance / status change writes an audit row with before and after.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.errors import ApiError, conflict, forbidden, not_found
from app.models import Role, User as DBUser, UserRole
from app.permissions import (CLEARANCE_ASSIGN, CLEARANCE_ASSIGN_RESTRICTED, USERS_MANAGE, effective_permissions)
from app.security import hash_password, password_problems
from app.services.auth_service import AuthContext, revoke_all_for_user
from app.settings import Settings
from config import DEFAULT_CLEARANCE, TIER_RANK


def _can_set_clearance(ctx: AuthContext, tier: str) -> None:
    if CLEARANCE_ASSIGN not in ctx.permissions:
        raise forbidden("Changing clearance requires the clearance-assignment permission.", "CLEARANCE_PERMISSION_REQUIRED")
    if tier == "restricted" and CLEARANCE_ASSIGN_RESTRICTED not in ctx.permissions:
        raise forbidden("Granting RESTRICTED clearance requires elevated approval.", "RESTRICTED_APPROVAL_REQUIRED")


def _set_roles(session: Session, user: DBUser, roles: Sequence[str], actor: DBUser) -> tuple[list, list]:
    new, old = set(roles), set(user.roles)
    for link in list(user.role_links):
        if link.role_name not in new:
            user.role_links.remove(link)
    for r in sorted(new - old):
        user.role_links.append(UserRole(user_id=user.id, role_name=r, granted_by=actor.id))
    return sorted(new - old), sorted(old - new)


def serialize(u: DBUser) -> dict:
    return {"id": u.id, "email": u.email, "name": u.name, "department": u.department, "roles": u.roles,
            "sensitivity_clearance": u.sensitivity_clearance, "is_active": u.is_active,
            "must_change_password": u.must_change_password,
            "permissions": sorted(effective_permissions(u.roles, u.explicit_permissions)),
            "created_at": u.created_at, "last_login_at": u.last_login_at}


def list_users(session: Session, *, q: Optional[str] = None, role: Optional[str] = None, active: Optional[bool] = None,
               page: int = 1, page_size: int = 50):
    stmt = select(DBUser)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(func.lower(DBUser.name).like(like) | func.lower(DBUser.email).like(like))
    if active is not None:
        stmt = stmt.where(DBUser.is_active == active)
    if role:
        stmt = stmt.where(DBUser.id.in_(select(UserRole.user_id).where(UserRole.role_name == role)))
    total = session.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = session.scalars(stmt.order_by(DBUser.name).limit(min(page_size, 200)).offset((max(page, 1) - 1) * page_size)).all()
    return rows, total


def create_user(session: Session, settings: Settings, ctx: AuthContext, *, email: str, name: str, department: Optional[str],
                roles: List[str], clearance: str, temporary_password: str, ip=None, request_id=None) -> DBUser:
    problems = password_problems(temporary_password, settings, email=email, name=name,
                                 min_length=settings.min_temporary_password_length)
    if problems:
        raise ApiError(422, "WEAK_PASSWORD", "Temporary password " + "; ".join(problems) + ".")
    if clearance != DEFAULT_CLEARANCE and TIER_RANK[clearance] > TIER_RANK[DEFAULT_CLEARANCE]:
        _can_set_clearance(ctx, clearance)                    # above INTERNAL only via the clearance permissions
    user = DBUser(email=email.strip().lower(), name=name.strip(), department=department, password_hash=hash_password(temporary_password),
                  is_active=True, must_change_password=True, sensitivity_clearance=clearance,
                  clearance_updated_by=ctx.db_user.id if clearance != DEFAULT_CLEARANCE else None,
                  clearance_updated_at=datetime.now(timezone.utc) if clearance != DEFAULT_CLEARANCE else None)
    session.add(user)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise conflict("An account with this email already exists.", "EMAIL_TAKEN")
    added, _ = _set_roles(session, user, roles, ctx.db_user)
    audit.record(session, "user.created", actor_id=ctx.db_user.id, target_type="user", target_id=str(user.id),
                 details={"email": user.email, "roles": added, "clearance": clearance}, ip=ip, request_id=request_id)
    session.commit()
    return user


def update_user(session: Session, ctx: AuthContext, target: DBUser, *, email=None, name=None, department=None, roles=None,
                clearance=None, fields_set: set, ip=None, request_id=None) -> DBUser:
    is_self = target.id == ctx.db_user.id
    changes = {}
    if "email" in fields_set and email is not None and email.lower() != target.email:
        changes["email"] = {"from": target.email, "to": email.lower()}
        target.email = email.lower()
    if "name" in fields_set and name is not None and name != target.name:
        changes["name"] = {"from": target.name, "to": name}
        target.name = name
    if "department" in fields_set and department != target.department:
        changes["department"] = {"from": target.department, "to": department}
        target.department = department
    if "roles" in fields_set and roles is not None and set(roles) != set(target.roles):
        if is_self:
            raise forbidden("You cannot change your own roles.", "SELF_MODIFICATION")
        added, removed = _set_roles(session, target, roles, ctx.db_user)
        changes["roles"] = {"added": added, "removed": removed}
        audit.record(session, "user.roles_changed", actor_id=ctx.db_user.id, target_type="user", target_id=str(target.id),
                     details={"added": added, "removed": removed}, ip=ip, request_id=request_id)
    if "sensitivity_clearance" in fields_set and clearance is not None and clearance != target.sensitivity_clearance:
        if is_self:
            raise forbidden("You cannot change your own clearance.", "SELF_MODIFICATION")
        _can_set_clearance(ctx, clearance)
        # lowering away from RESTRICTED is also an elevated action: it removes someone's access to that tier
        before = target.sensitivity_clearance
        target.sensitivity_clearance = clearance
        target.clearance_updated_by, target.clearance_updated_at = ctx.db_user.id, datetime.now(timezone.utc)
        audit.record(session, "user.clearance_changed", actor_id=ctx.db_user.id, target_type="user", target_id=str(target.id),
                     details={"from": before, "to": clearance}, ip=ip, request_id=request_id)
        changes["sensitivity_clearance"] = {"from": before, "to": clearance}
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise conflict("An account with this email already exists.", "EMAIL_TAKEN")
    if changes:
        audit.record(session, "user.updated", actor_id=ctx.db_user.id, target_type="user", target_id=str(target.id),
                     details={"fields": sorted(changes)}, ip=ip, request_id=request_id)
    session.commit()
    return target


def _active_user_managers(session: Session, excluding: Optional[uuid.UUID] = None) -> int:
    n = 0
    for u in session.scalars(select(DBUser).where(DBUser.is_active.is_(True))):
        if u.id != excluding and USERS_MANAGE in effective_permissions(u.roles, u.explicit_permissions):
            n += 1
    return n


def deactivate_user(session: Session, ctx: AuthContext, target: DBUser, *, ip=None, request_id=None) -> DBUser:
    if target.id == ctx.db_user.id:
        raise forbidden("You cannot deactivate your own account.", "SELF_MODIFICATION")
    if USERS_MANAGE in effective_permissions(target.roles, target.explicit_permissions) and _active_user_managers(session, target.id) == 0:
        raise conflict("The last active account able to manage employees cannot be deactivated.", "LAST_USER_MANAGER")
    if target.is_active:
        target.is_active, target.deactivated_at = False, datetime.now(timezone.utc)
        revoked = revoke_all_for_user(session, target.id, "account_deactivated")
        audit.record(session, "user.deactivated", actor_id=ctx.db_user.id, target_type="user", target_id=str(target.id),
                     details={"sessions_revoked": revoked}, ip=ip, request_id=request_id)
    session.commit()
    return target


def reactivate_user(session: Session, ctx: AuthContext, target: DBUser, *, ip=None, request_id=None) -> DBUser:
    if not target.is_active:
        target.is_active, target.deactivated_at, target.failed_login_count, target.locked_until = True, None, 0, None
        audit.record(session, "user.reactivated", actor_id=ctx.db_user.id, target_type="user", target_id=str(target.id), ip=ip, request_id=request_id)
    session.commit()
    return target


def get_or_404(session: Session, user_id: uuid.UUID) -> DBUser:
    u = session.get(DBUser, user_id)
    if u is None:
        raise not_found("User")
    return u
