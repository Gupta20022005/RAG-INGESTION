"""Operator commands. Administrative permissions are deliberately NOT grantable over HTTP: a user who can
manage employees must not be able to mint themselves (or an accomplice) approval powers.

    python -m app.cli create-user --email a@x.com --name "A" --roles finance --clearance internal
    python -m app.cli grant-permission --email sec@x.com --permission clearance:assign
    python -m app.cli seed-demo            (development only; needs DEMO_PASSWORD)
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from sqlalchemy import select

from app import audit
from app.bootstrap import seed_roles
from app.db import make_engine, make_session_factory
from app.models import User, UserPermission, UserRole
from app.permissions import ALL_PERMISSIONS, CLEARANCE_ASSIGN, CLEARANCE_ASSIGN_RESTRICTED, DOCUMENTS_APPROVE_ORG_WIDE, DOCUMENTS_REVIEW
from app.security import hash_password, password_problems
from app.settings import load_settings
from config import ORGANIZATIONAL_ROLES, SENSITIVITY_TIERS

# DEMO DATA. Explicit roles and clearances; nothing derived. Note: no demo account holds 'all', Executive holds
# only 'executive', and nobody has RESTRICTED by default.
DEMO_USERS = [
    ("finance@rbrag.demo", "Aanya Mehta", "Finance", ["finance"], "confidential"),
    ("hr@rbrag.demo", "David Chen", "People Operations", ["hr"], "confidential"),
    ("executive@rbrag.demo", "Maria Rodriguez", "Office of the CEO", ["executive"], "confidential"),
    ("sales@rbrag.demo", "James Okoro", "Revenue", ["sales"], "internal"),
    ("engineer@rbrag.demo", "Priya Iyer", "Platform Engineering", ["engineering"], "internal"),
    ("legal@rbrag.demo", "Sofia Bianchi", "Legal & Compliance", ["legal"], "confidential"),
]
SECURITY_ADMIN = ("secadmin@rbrag.demo", "Security Administrator", "Security", [], "internal")


def _session():
    return make_session_factory(make_engine(load_settings().database_url))()


def _create(session, settings, email, name, dept, roles, clearance, password, must_change=False):
    minimum_length = settings.min_temporary_password_length if must_change else settings.min_password_length
    bad = password_problems(password, settings, email=email, name=name, min_length=minimum_length)
    if bad:
        raise SystemExit("password " + "; ".join(bad))
    u = User(email=email.lower(), name=name, department=dept, password_hash=hash_password(password), sensitivity_clearance=clearance,
             must_change_password=must_change)
    session.add(u)
    session.flush()
    for r in roles:
        session.add(UserRole(user_id=u.id, role_name=r))
    audit.record(session, "user.created", target_type="user", target_id=str(u.id),
                 details={"via": "cli", "roles": roles, "clearance": clearance})
    return u


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-user")
    c.add_argument("--email", required=True); c.add_argument("--name", required=True); c.add_argument("--department")
    c.add_argument("--roles", default=""); c.add_argument("--clearance", default="internal", choices=SENSITIVITY_TIERS)
    g = sub.add_parser("grant-permission")
    g.add_argument("--email", required=True); g.add_argument("--permission", required=True, choices=sorted(ALL_PERMISSIONS))
    sub.add_parser("seed-demo")
    a = ap.parse_args(argv)
    settings = load_settings()
    s = _session()
    seed_roles(s)
    if a.cmd == "create-user":
        roles = [r for r in a.roles.split(",") if r]
        if any(r not in ORGANIZATIONAL_ROLES for r in roles):
            raise SystemExit(f"roles must be a subset of {ORGANIZATIONAL_ROLES} ('all' is not a role)")
        pw = os.environ.get("NEW_USER_PASSWORD") or getpass.getpass("Initial password: ")
        _create(s, settings, a.email, a.name, a.department, roles, a.clearance, pw, must_change=True)
        s.commit(); print("created (must change password at first login)")
    elif a.cmd == "grant-permission":
        u = s.scalar(select(User).where(User.email == a.email.lower()))
        if not u:
            raise SystemExit("no such user")
        if not s.get(UserPermission, (u.id, a.permission)):
            s.add(UserPermission(user_id=u.id, permission=a.permission))
            audit.record(s, "permission.granted", target_type="user", target_id=str(u.id), details={"permission": a.permission, "via": "cli"})
        s.commit(); print("granted")
    elif a.cmd == "seed-demo":
        if settings.is_production:
            raise SystemExit("refusing to seed demo accounts in production")
        pw = os.environ.get("DEMO_PASSWORD")
        if not pw:
            raise SystemExit("set DEMO_PASSWORD (no default password is shipped)")
        for email, name, dept, roles, clr in DEMO_USERS + [SECURITY_ADMIN]:
            if s.scalar(select(User).where(User.email == email)):
                continue
            u = _create(s, settings, email, name, dept, roles, clr, pw)
            if email == SECURITY_ADMIN[0]:           # a security administrator: administers, reads nothing (no document roles)
                for p in (CLEARANCE_ASSIGN, CLEARANCE_ASSIGN_RESTRICTED, DOCUMENTS_REVIEW, DOCUMENTS_APPROVE_ORG_WIDE):
                    s.add(UserPermission(user_id=u.id, permission=p))
        s.commit(); print("seeded demo accounts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
