"""Database audit trail. Rows are added to the CALLER'S session, so an audit record commits (or
rolls back) atomically with the change it describes. Never put secrets or token values in `details`."""

from __future__ import annotations

import uuid
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models import AuditLog


def record(session: Session, action: str, *, actor_id: Optional[uuid.UUID] = None, target_type: Optional[str] = None,
           target_id: Optional[str] = None, details: Optional[Dict[str, Any]] = None, ip: Optional[str] = None,
           request_id: Optional[str] = None) -> AuditLog:
    row = AuditLog(actor_id=actor_id, action=action, target_type=target_type,
                   target_id=str(target_id) if target_id is not None else None,
                   details=details or {}, ip=ip, request_id=request_id)
    session.add(row)
    return row
