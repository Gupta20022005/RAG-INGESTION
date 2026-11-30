from __future__ import annotations

import uuid
from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field

# 'all' is not a member: it is rejected by validation (422) before any code runs.
RoleName = Literal["finance", "hr", "legal", "engineering", "sales", "executive"]
Tier = Literal["public", "internal", "confidential", "restricted"]
_strict = ConfigDict(extra="forbid")      # unknown fields (e.g. an injected "roles" on /chat) are rejected, not ignored


class LoginIn(BaseModel):
    model_config = _strict
    email: str = Field(max_length=320)
    password: str = Field(max_length=256)


class ChangePasswordIn(BaseModel):
    model_config = _strict
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    name: str
    department: Optional[str] = None
    roles: List[str]
    sensitivity_clearance: str
    is_active: bool
    must_change_password: bool = False
    permissions: List[str] = []
    created_at: datetime
    last_login_at: Optional[datetime] = None


class CreateUserIn(BaseModel):
    model_config = _strict
    email: EmailStr
    name: str = Field(min_length=1, max_length=200)
    department: Optional[str] = Field(default=None, max_length=100)
    roles: List[RoleName] = []
    sensitivity_clearance: Tier = "internal"
    temporary_password: str = Field(max_length=256)


class UpdateUserIn(BaseModel):
    model_config = _strict
    email: Optional[EmailStr] = None
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    department: Optional[str] = Field(default=None, max_length=100)
    roles: Optional[List[RoleName]] = None
    sensitivity_clearance: Optional[Tier] = None


class ChatIn(BaseModel):
    model_config = _strict
    message: str = Field(min_length=1, max_length=4000)
    conversation_id: Optional[uuid.UUID] = None


class PolicyIn(BaseModel):
    """A reviewer's decision for a document: either departmental roles, or the org-wide scope — never both."""
    model_config = _strict
    roles: List[RoleName] = []
    scope_all: bool = False
    sensitivity_tier: Tier
    note: Optional[str] = Field(default=None, max_length=1000)
