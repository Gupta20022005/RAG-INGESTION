"""Authentication, token handling, user management, separation of duties, audit."""

import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.models import AuditLog, RefreshToken, User as DBUser
from app.permissions import CLEARANCE_ASSIGN, CLEARANCE_ASSIGN_RESTRICTED
from app.security import create_access_token
from tests.conftest import PASSWORD

CSRF = {"X-Requested-With": "rbrag"}


# =========================================================== login / tokens
class TestLogin:
    def test_success_sets_httponly_strict_cookie_and_returns_access_token(self, world):
        world.make_user("a@x.com", ["finance"])
        r = world.client.post("/api/auth/login", json={"email": "A@X.com", "password": PASSWORD})
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        body = r.json()
        assert body["token_type"] == "bearer" and body["user"]["roles"] == ["finance"] and "refresh_token" not in body
        c = r.headers["set-cookie"].lower()
        assert "httponly" in c and "samesite=strict" in c and "path=/api/auth" in c

    def test_failures_are_indistinguishable(self, world):
        world.make_user("a@x.com", ["finance"]); world.make_user("off@x.com", ["finance"], active=False)
        msgs = {world.client.post("/api/auth/login", json={"email": e, "password": p}).json()["error"]["message"]
                for e, p in [("a@x.com", "wrong-password-123"), ("ghost@x.com", PASSWORD), ("off@x.com", PASSWORD)]}
        assert len(msgs) == 1

    def test_lockout_after_repeated_failures_even_with_the_right_password(self, world):
        world.make_user("a@x.com", ["finance"])
        for _ in range(3):
            assert world.client.post("/api/auth/login", json={"email": "a@x.com", "password": "nope-nope-nope"}).status_code == 401
        assert world.client.post("/api/auth/login", json={"email": "a@x.com", "password": PASSWORD}).status_code == 401
        assert [a for a in world.audit_actions("auth.account_locked")]

    def test_password_never_appears_in_validation_errors(self, world):
        r = world.client.post("/api/auth/login", json={"email": "a@x.com", "password": "x" * 300})
        assert r.status_code == 422 and "xxxxxxxx" not in r.text


class TestAccessToken:
    def test_requests_without_a_valid_token_are_rejected(self, world):
        world.make_user("a@x.com", ["finance"])
        assert world.client.get("/api/auth/me").status_code == 401
        assert world.client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401
        assert world.client.get("/api/auth/me", headers={"Authorization": "Basic abc"}).status_code == 401

    def test_forged_tokens_are_rejected(self, world):
        uid = world.make_user("a@x.com", ["finance"])
        now = int(time.time())
        claims = {"sub": uid, "typ": "access", "iat": now, "exp": now + 600}
        for tok in (jwt.encode(claims, "wrong-secret-wrong-secret-wrong-secret-0000", algorithm="HS256"),
                    jwt.encode(claims, None, algorithm="none"),
                    jwt.encode({**claims, "typ": "refresh"}, world.settings.jwt_secret, algorithm="HS256"),
                    jwt.encode({**claims, "exp": now - 5}, world.settings.jwt_secret, algorithm="HS256")):
            assert world.client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401

    def test_roles_or_clearance_claims_in_a_token_are_ignored(self, world):
        uid = world.make_user("a@x.com", ["finance"], "internal")
        now = int(time.time())
        tok = jwt.encode({"sub": uid, "typ": "access", "iat": now, "exp": now + 600, "roles": ["executive", "hr"],
                          "sensitivity_clearance": "restricted", "permissions": ["users:manage"]}, world.settings.jwt_secret, algorithm="HS256")
        me = world.client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"}).json()
        assert me["roles"] == ["finance"] and me["sensitivity_clearance"] == "internal" and me["permissions"] == []
        assert world.client.get("/api/users", headers={"Authorization": f"Bearer {tok}"}).status_code == 403
        # ...and the principal that drives DOCUMENT ACCESS ignores them too (this is what retrieval actually uses)
        import json as _json
        world.make_user("ex@x.com", ["executive"], "restricted"); hx = world.login("ex@x.com")
        world.upload(hx, "board.txt", "Board strategy ZXEXEC9 " * 8, llm_reply=_json.dumps({"roles": ["executive"], "tier": "internal", "confidence": 0.95, "reason": "t", "needs_review": False}))
        assert world.client.get("/api/documents", headers=hx).json()["total"] == 1                       # sanity: executive sees it
        forged = {"Authorization": f"Bearer {tok}"}
        assert world.client.get("/api/documents", headers=forged).json()["total"] == 0
        n = len(world.prompts)
        assert world.chat(forged, "ZXEXEC9 board strategy").json()["assistant_message"]["sources"] == [] and len(world.prompts) == n

    def test_deactivation_and_permission_changes_take_effect_on_the_very_next_request(self, world):
        uid = world.make_user("a@x.com", ["finance"], "confidential")
        h = world.login("a@x.com")
        assert world.client.get("/api/auth/me", headers=h).json()["roles"] == ["finance"]
        world.set_user(uid, roles=["hr"], sensitivity_clearance="public")
        me = world.client.get("/api/auth/me", headers=h).json()
        assert me["roles"] == ["hr"] and me["sensitivity_clearance"] == "public"          # same token, fresh database state
        world.set_user(uid, is_active=False)
        assert world.client.get("/api/auth/me", headers=h).status_code == 401


class TestRefreshRotation:
    def _login(self, world):
        world.make_user("a@x.com", ["finance"])
        r = world.client.post("/api/auth/login", json={"email": "a@x.com", "password": PASSWORD})
        return r.cookies.get("rbrag_refresh")

    def test_refresh_rotates_and_old_token_reuse_revokes_the_whole_family(self, world):
        old = self._login(world)
        r = world.client.post("/api/auth/refresh", headers=CSRF)
        assert r.status_code == 200
        new = world.client.cookies.get("rbrag_refresh")
        assert new and new != old
        # attacker replays the stolen (already rotated) token
        replay = world.client.post("/api/auth/refresh", headers=CSRF, cookies={"rbrag_refresh": old})
        assert replay.status_code == 401
        assert world.audit_actions("auth.refresh_reuse_detected")
        # the legitimate, newer token is now dead too (family revoked)
        assert world.client.post("/api/auth/refresh", headers=CSRF, cookies={"rbrag_refresh": new}).status_code == 401

    def test_refresh_requires_the_csrf_header(self, world):
        self._login(world)
        assert world.client.post("/api/auth/refresh").status_code == 403
        assert world.client.post("/api/auth/logout").status_code == 403

    def test_tokens_are_stored_hashed(self, world):
        raw = self._login(world)
        with world.sf() as s:
            assert all(raw not in t.token_hash and len(t.token_hash) == 64 for t in s.query(RefreshToken))

    def test_logout_revokes_and_is_idempotent(self, world):
        raw = self._login(world)
        assert world.client.post("/api/auth/logout", headers=CSRF).status_code == 204
        assert world.client.post("/api/auth/refresh", headers=CSRF, cookies={"rbrag_refresh": raw}).status_code == 401
        assert world.client.post("/api/auth/logout", headers=CSRF).status_code == 204

    def test_expired_refresh_token_is_rejected(self, world):
        raw = self._login(world)
        with world.sf() as s:
            for t in s.query(RefreshToken): t.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            s.commit()
        assert world.client.post("/api/auth/refresh", headers=CSRF, cookies={"rbrag_refresh": raw}).status_code == 401

    def test_deactivated_user_cannot_refresh(self, world):
        raw = self._login(world)
        with world.sf() as s:
            s.query(DBUser).update({"is_active": False}); s.commit()
        assert world.client.post("/api/auth/refresh", headers=CSRF, cookies={"rbrag_refresh": raw}).status_code == 401


class TestPasswordChange:
    def test_wrong_current_weak_new_and_reuse_are_rejected(self, world):
        world.make_user("a@x.com", ["finance"]); h = world.login("a@x.com")
        post = lambda cur, new: world.client.post("/api/auth/change-password", headers=h, json={"current_password": cur, "new_password": new})
        assert post("nope-nope-nope-0", "a-brand-new-passphrase").status_code == 400
        assert post(PASSWORD, "short").status_code == 422
        assert post(PASSWORD, "aaaaaaaaaaaaaaaa").status_code == 422
        assert post(PASSWORD, PASSWORD).status_code == 422

    def test_success_kills_other_sessions_and_older_access_tokens(self, world):
        uid = world.make_user("a@x.com", ["finance"])
        c2, h2 = world.client_for("a@x.com")                                       # a second device
        old_access = jwt.encode({"sub": uid, "typ": "access", "iat": int(time.time()) - 600, "exp": int(time.time()) + 600},
                                world.settings.jwt_secret, algorithm="HS256")
        h = world.login("a@x.com")
        r = world.client.post("/api/auth/change-password", headers=h, json={"current_password": PASSWORD, "new_password": "a-brand-new-passphrase"})
        assert r.status_code == 200
        assert world.client.get("/api/auth/me", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
        assert c2.post("/api/auth/refresh", headers=CSRF).status_code == 401                # other device's session revoked
        assert world.client.post("/api/auth/login", json={"email": "a@x.com", "password": PASSWORD}).status_code == 401
        assert world.client.post("/api/auth/login", json={"email": "a@x.com", "password": "a-brand-new-passphrase"}).status_code == 200

    def test_temporary_password_only_allows_changing_it(self, world):
        world.make_user("new@x.com", ["finance"], must_change=True); h = world.login("new@x.com")
        assert world.client.get("/api/auth/me", headers=h).status_code == 200
        for path in ("/api/documents", "/api/conversations"):
            r = world.client.get(path, headers=h)
            assert r.status_code == 403 and r.json()["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"
        assert world.client.post("/api/chat", headers=h, json={"message": "hi"}).status_code == 403
        r = world.client.post("/api/auth/change-password", headers=h, json={"current_password": PASSWORD, "new_password": "my-own-new-passphrase"})
        h2 = {"Authorization": f"Bearer {r.json()['access_token']}"}
        assert world.client.get("/api/documents", headers=h2).status_code == 200


# =========================================================== user management
class TestUserManagement:
    @pytest.fixture
    def people(self, world):
        ids = dict(
            hr=world.make_user("hr@x.com", ["hr"], "confidential"),          # HR: users:manage via role default, NO clearance power
            emp=world.make_user("emp@x.com", ["finance"], "internal"),
            sec=world.make_user("sec@x.com", [], "internal", perms=[CLEARANCE_ASSIGN]),
            elev=world.make_user("elev@x.com", [], "internal", perms=[CLEARANCE_ASSIGN, CLEARANCE_ASSIGN_RESTRICTED]),
        )
        hdr = {k: world.login(f"{k}@x.com") for k in ("hr", "emp", "sec", "elev")}
        return ids, hdr

    def test_only_user_managers_may_list_or_create(self, world, people):
        ids, h = people
        assert world.client.get("/api/users", headers=h["emp"]).status_code == 403
        assert world.client.get("/api/users", headers=h["sec"]).status_code == 403       # clearance power is not directory power
        r = world.client.get("/api/users", headers=h["hr"])
        assert r.status_code == 200 and r.json()["total"] == 4
        body = {"email": "n@x.com", "name": "New Hire", "roles": ["sales"], "temporary_password": "temporary-passphrase-1"}
        assert world.client.post("/api/users", headers=h["emp"], json=body).status_code == 403
        r = world.client.post("/api/users", headers=h["hr"], json=body)
        assert r.status_code == 201 and r.json()["sensitivity_clearance"] == "internal" and r.json()["must_change_password"]

    def test_all_and_unknown_roles_cannot_be_assigned_over_the_api(self, world, people):
        _, h = people
        for roles in (["all"], ["finance", "all"], ["superuser"]):
            r = world.client.post("/api/users", headers=h["hr"], json={"email": "n@x.com", "name": "N", "roles": roles, "temporary_password": "temporary-passphrase-1"})
            assert r.status_code == 422, roles
        r = world.client.patch(f"/api/users/{people[0]['emp']}", headers=h["hr"], json={"roles": ["all"]})
        assert r.status_code == 422

    def test_creation_defaults_to_internal_and_higher_clearance_needs_the_clearance_permission(self, world, people):
        _, h = people
        body = lambda c: {"email": f"{c}@x.com", "name": "N N", "roles": ["legal"], "sensitivity_clearance": c, "temporary_password": "temporary-passphrase-1"}
        assert world.client.post("/api/users", headers=h["hr"], json=body("confidential")).status_code == 403
        assert world.client.post("/api/users", headers=h["hr"], json=body("restricted")).status_code == 403
        assert world.client.post("/api/users", headers=h["hr"], json=body("public")).status_code == 201

    def test_weak_temporary_password_and_duplicate_email(self, world, people):
        _, h = people
        base = {"email": "n@x.com", "name": "New Hire", "roles": [], "temporary_password": "short"}
        assert world.client.post("/api/users", headers=h["hr"], json=base).status_code == 422
        base["temporary_password"] = "temporary-passphrase-1"
        assert world.client.post("/api/users", headers=h["hr"], json=base).status_code == 201
        assert world.client.post("/api/users", headers=h["hr"], json=base).status_code == 409

    def test_hr_cannot_change_clearance_but_a_clearance_administrator_can_and_it_is_audited(self, world, people):
        ids, h = people
        url = f"/api/users/{ids['emp']}"
        assert world.client.patch(url, headers=h["hr"], json={"sensitivity_clearance": "confidential"}).status_code == 403
        # the clearance administrator holds no users:manage, so cannot PATCH at all; the directory + clearance duties are separate
        assert world.client.patch(url, headers=h["sec"], json={"sensitivity_clearance": "confidential"}).status_code == 403
        world.make_user("both@x.com", ["hr"], "internal", perms=[CLEARANCE_ASSIGN]); hb = world.login("both@x.com")
        r = world.client.patch(url, headers=hb, json={"sensitivity_clearance": "confidential"})
        assert r.status_code == 200 and r.json()["sensitivity_clearance"] == "confidential"
        ev = [d for a, d, _ in world.audit_actions("user.clearance_changed")]
        assert ev == [{"from": "internal", "to": "confidential"}]

    def test_restricted_requires_elevated_approval(self, world, people):
        ids, h = people
        world.make_user("hr2@x.com", ["hr"], "internal", perms=[CLEARANCE_ASSIGN]); h2 = world.login("hr2@x.com")
        url = f"/api/users/{ids['emp']}"
        r = world.client.patch(url, headers=h2, json={"sensitivity_clearance": "restricted"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "RESTRICTED_APPROVAL_REQUIRED"
        world.make_user("hr3@x.com", ["hr"], "internal", perms=[CLEARANCE_ASSIGN, CLEARANCE_ASSIGN_RESTRICTED]); h3 = world.login("hr3@x.com")
        assert world.client.patch(url, headers=h3, json={"sensitivity_clearance": "restricted"}).status_code == 200

    def test_role_changes_are_audited_with_before_and_after(self, world, people):
        ids, h = people
        r = world.client.patch(f"/api/users/{ids['emp']}", headers=h["hr"], json={"roles": ["finance", "legal"]})
        assert r.status_code == 200 and r.json()["roles"] == ["finance", "legal"]
        r = world.client.patch(f"/api/users/{ids['emp']}", headers=h["hr"], json={"roles": ["legal"]})
        ev = [d for a, d, actor in world.audit_actions("user.roles_changed")]
        assert ev == [{"added": ["legal"], "removed": []}, {"added": [], "removed": ["finance"]}]
        assert all(actor == ids["hr"] for _, _, actor in world.audit_actions("user.roles_changed"))

    def test_nobody_can_change_their_own_roles_or_clearance(self, world, people):
        ids, h = people
        world.make_user("hrboss@x.com", ["hr"], "internal", perms=[CLEARANCE_ASSIGN]); hb = world.login("hrboss@x.com")
        me = world.client.get("/api/auth/me", headers=hb).json()["id"]
        assert world.client.patch(f"/api/users/{me}", headers=hb, json={"roles": ["hr", "finance"]}).status_code == 403    # HR cannot grant itself Finance
        assert world.client.patch(f"/api/users/{me}", headers=hb, json={"sensitivity_clearance": "confidential"}).status_code == 403
        assert world.client.patch(f"/api/users/{ids['hr']}", headers=h["hr"], json={"roles": ["hr", "executive"]}).status_code == 403

    def test_mass_assignment_is_rejected(self, world, people):
        ids, h = people
        for field in ({"permissions": ["users:manage"]}, {"is_active": False}, {"id": str(uuid.uuid4())}, {"password_hash": "x"}, {"must_change_password": False}):
            assert world.client.patch(f"/api/users/{ids['emp']}", headers=h["hr"], json=field).status_code == 422, field

    def test_employees_may_read_only_themselves(self, world, people):
        ids, h = people
        assert world.client.get(f"/api/users/{ids['emp']}", headers=h["emp"]).status_code == 200
        assert world.client.get(f"/api/users/{ids['hr']}", headers=h["emp"]).status_code == 403
        assert world.client.get(f"/api/users/{ids['emp']}", headers=h["hr"]).status_code == 200

    def test_deactivate_reactivate_and_guards(self, world, people):
        ids, h = people
        assert world.client.delete(f"/api/users/{ids['hr']}", headers=h["hr"]).status_code == 403          # not yourself
        assert world.client.delete(f"/api/users/{ids['emp']}", headers=h["emp"]).status_code == 403
        r = world.client.delete(f"/api/users/{ids['emp']}", headers=h["hr"])
        assert r.status_code == 200 and r.json()["is_active"] is False
        assert world.client.get("/api/auth/me", headers=h["emp"]).status_code == 401                       # immediate effect
        assert world.client.post("/api/auth/login", json={"email": "emp@x.com", "password": PASSWORD}).status_code == 401
        assert world.client.post(f"/api/users/{ids['emp']}/reactivate", headers=h["hr"]).json()["is_active"] is True
        assert world.client.post("/api/auth/login", json={"email": "emp@x.com", "password": PASSWORD}).status_code == 200

    def test_a_user_manager_cannot_lock_the_directory_out(self, world):
        """Self-deactivation is forbidden and the actor must itself be a manager, so at least one other active manager
        always remains when someone else is deactivated; `_active_user_managers` is the defence-in-depth behind that."""
        from app.services.user_service import _active_user_managers
        a = world.make_user("hr1@x.com", ["hr"]); b = world.make_user("hr2@x.com", ["hr"])
        h1 = world.login("hr1@x.com")
        assert world.client.delete(f"/api/users/{a}", headers=h1).status_code == 403                  # not yourself
        with world.sf() as s:
            assert _active_user_managers(s) == 2 and _active_user_managers(s, excluding=uuid.UUID(b)) == 1
        assert world.client.delete(f"/api/users/{b}", headers=h1).status_code == 200
        with world.sf() as s:
            assert _active_user_managers(s) == 1
        assert world.client.delete(f"/api/users/{b}", headers=h1).status_code == 200                  # idempotent

    def test_hr_administration_confers_no_document_access(self, world):
        """The point of separating the two: HR can run the directory, and still reads only what its roles allow."""
        world.make_user("hr@x.com", ["hr"], "restricted"); world.make_user("fin@x.com", ["finance"], "restricted")
        hf = world.login("fin@x.com"); hh = world.login("hr@x.com")
        world.upload(hf, "budget.txt", "Invoice budget revenue accounting audit ledger expense. Internal draft. ZXFIN9 " * 3)
        assert world.client.get("/api/documents", headers=hf).json()["total"] == 1
        assert world.client.get("/api/documents", headers=hh).json()["total"] == 0
        assert world.client.get("/api/users", headers=hh).status_code == 200


@pytest.mark.real_argon2
def test_passwords_use_argon2id_with_production_parameters():
    from app.security import hash_password, needs_rehash, verify_password
    h = hash_password("correct-horse-battery-staple")
    assert h.startswith("$argon2id$") and not needs_rehash(h)
    assert verify_password("correct-horse-battery-staple", h) and not verify_password("wrong", h)
    assert not verify_password("anything", None)                    # unknown account: constant-ish work, always False
