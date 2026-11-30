"""Role policy, sensitivity policy and the principal — the authorization rule itself.

    ACCESS = EXPLICIT_ROLE_MATCH AND CLEARANCE_ALLOWED AND NOT_QUARANTINED
"""

import dataclasses
import itertools
import json

import chromadb
import pytest

from config import ORGANIZATIONAL_ROLES, TIER_RANK, role_flag
from ingestion.metadata import access_metadata
from ingestion.vector_store import UnfilteredQueryError
from policy.access import (InvalidPrincipalError, PolicyViolation, authorize_metadata, normalize_roles, parse_chunk_policy,
                           validate_access_state)
from query.access_control import DENY_ALL_FILTER, build_access_filter
from query.auth import AuthenticationError, User, allowed_sensitivity_tiers, authenticate_user, verify_role


def chunk(roles=(), tier="internal", all_=False, quarantined=False):
    return access_metadata([] if quarantined else list(roles), "restricted" if quarantined else tier, scope_all=all_,
                           org_wide_approved=all_, quarantined=quarantined)


def U(roles, clearance="internal", active=True):
    return User("u", list(roles), clearance, active)


def can(user, meta):
    return authorize_metadata(user, meta).allowed


# ----------------------------------------------------------- the principal
class TestPrincipal:
    def test_exactly_six_roles_and_all_is_never_a_role(self):
        with pytest.raises(InvalidPrincipalError):
            U(["finance", "all"])
        with pytest.raises(InvalidPrincipalError):
            U(["all"])
        with pytest.raises(InvalidPrincipalError):
            U(["intern"])

    def test_employee_may_hold_one_or_several_explicit_roles(self):
        assert U(["finance"]).roles == ("finance",)
        assert U(["executive", "finance"]).roles == ("executive", "finance")
        assert U(["finance", "legal"]).roles == ("finance", "legal")
        assert U([]).roles == ()

    def test_principal_is_immutable_including_roles(self):
        u = U(["finance"])
        with pytest.raises(dataclasses.FrozenInstanceError):
            u.roles = ("executive",)
        with pytest.raises(dataclasses.FrozenInstanceError):
            u.sensitivity_clearance = "restricted"
        with pytest.raises(AttributeError):
            u.roles.append("executive")             # the old List[str] field allowed exactly this

    def test_principal_fields(self):
        assert [f.name for f in dataclasses.fields(User)] == ["user_id", "roles", "sensitivity_clearance", "is_active"]
        with pytest.raises(TypeError):
            User("u", ["finance"], "internal")      # is_active has no default: forgetting it is loud

    def test_invalid_clearance_rejected(self):
        with pytest.raises(InvalidPrincipalError):
            U(["finance"], "top-secret")

    def test_no_demo_tokens_and_unconfigured_auth_fails_closed(self):
        for t in ("demo-token-exec", "demo-token-finance", "anything"):
            with pytest.raises(AuthenticationError):
                authenticate_user(t)

    def test_verify_role(self):
        assert verify_role(U(["finance"]), ["finance"])
        assert not verify_role(U(["finance"]), ["hr"])
        assert not verify_role(U(["executive"]), ["finance"])          # no automatic departmental role
        assert not verify_role(U(["finance"], active=False), None)
        assert verify_role(U(["finance"]), None)
        with pytest.raises(ValueError):
            verify_role(U(["finance"]), ["all"])                       # 'all' is not a role to require

    def test_clearance_is_independent_of_role(self):
        for role in ORGANIZATIONAL_ROLES:
            assert allowed_sensitivity_tiers(U([role])) == ["public", "internal"]
        assert allowed_sensitivity_tiers(U(["executive"], "restricted"))[-1] == "restricted"


# ----------------------------------------------------------- role policy
class TestRolePolicy:
    def test_departmental_role_match(self):
        assert can(U(["finance"]), chunk(["finance"]))
        assert not can(U(["finance"]), chunk(["hr"]))
        assert not can(U(["hr"]), chunk(["finance"]))

    def test_explicit_multi_role_access_is_the_union(self):
        u = U(["finance", "legal"], "restricted")
        assert can(u, chunk(["finance"])) and can(u, chunk(["legal"]))
        assert not can(u, chunk(["hr"]))

    def test_document_owned_by_two_roles_is_visible_to_either(self):
        d = chunk(["legal", "executive"], "confidential")
        assert can(U(["legal"], "confidential"), d) and can(U(["executive"], "confidential"), d)
        assert not can(U(["finance"], "restricted"), d)

    def test_no_automatic_executive_access(self):
        e = U(["executive"], "restricted")
        for r in ORGANIZATIONAL_ROLES:
            if r != "executive":
                assert not can(e, chunk([r], "public")), r
        assert can(U(["executive", "finance"], "restricted"), chunk(["finance"]))          # only with explicit Finance

    def test_hr_has_no_automatic_global_document_access(self):
        hr = U(["hr"], "restricted")
        assert can(hr, chunk(["hr"]))
        for r in ORGANIZATIONAL_ROLES:
            if r != "hr":
                assert not can(hr, chunk([r], "public"))

    def test_org_wide_available_to_every_active_employee_within_clearance(self):
        d = chunk(all_=True, tier="internal")
        for r in ORGANIZATIONAL_ROLES:
            assert can(U([r]), d), r
        assert not can(U([]), d)                                     # no valid role => nothing, not even org-wide
        assert not can(U(["finance"], active=False), d)

    def test_org_wide_never_bypasses_clearance(self):
        assert not can(U(["finance"], "public"), chunk(all_=True, tier="internal"))
        assert can(U(["finance"], "public"), chunk(all_=True, tier="public"))

    def test_public_sensitivity_does_not_imply_org_wide(self):
        d = chunk(["finance"], "public")
        assert can(U(["finance"]), d)
        for r in ORGANIZATIONAL_ROLES:
            if r != "finance":
                assert not can(U([r], "restricted"), d), r

    def test_spec_examples_finance_internal(self):
        u = U(["finance"], "internal")
        assert can(u, chunk(["finance"], "public"))
        assert can(u, chunk(["finance"], "internal"))
        assert not can(u, chunk(["finance"], "confidential"))
        assert not can(u, chunk(["hr"], "internal"))
        assert can(u, chunk(all_=True, tier="internal"))

    def test_spec_examples_legal_restricted(self):
        u = U(["legal"], "restricted")
        assert can(u, chunk(["legal"], "restricted"))
        assert not can(u, chunk(["finance"], "restricted"))
        assert not can(u, chunk(all_=True, tier="internal") | {"sensitivity_tier": "restricted", "sensitivity_rank": 3})  # malformed => denied

    def test_spec_examples_executive_internal(self):
        u = U(["executive"], "internal")
        assert can(u, chunk(["executive"], "internal"))
        assert not can(u, chunk(["finance"], "internal"))
        assert not can(u, chunk(["legal"], "confidential"))
        assert can(u, chunk(all_=True, tier="internal"))


# ----------------------------------------------------------- sensitivity policy
@pytest.mark.parametrize("clearance", list(TIER_RANK))
def test_clearance_boundary(clearance):
    u = U(["finance"], clearance)
    for tier, rank in TIER_RANK.items():
        assert can(u, chunk(["finance"], tier)) == (rank <= TIER_RANK[clearance]), (clearance, tier)


# ----------------------------------------------------------- quarantine & malformed data
class TestQuarantineAndMalformed:
    def test_quarantined_is_visible_to_nobody(self):
        q = chunk(quarantined=True)
        for roles in itertools.chain([[]], ([r] for r in ORGANIZATIONAL_ROLES), [list(ORGANIZATIONAL_ROLES)]):
            assert not can(U(roles, "restricted"), q)

    def test_quarantine_shape(self):
        q = chunk(quarantined=True)
        assert q["allowed_roles"] == "" and q["sensitivity_rank"] == 3 and q["sensitivity_tier"] == "restricted"
        assert q["classification_status"] == "needs_review" and q["quarantined"] is True
        assert not any(q[role_flag(r)] for r in ORGANIZATIONAL_ROLES + ["all"])

    def test_string_booleans_are_not_truthy(self):
        m = chunk(["finance"])
        m["quarantined"] = "False"                # a truthy string must not be treated as a bool
        assert parse_chunk_policy(m) is None and not can(U(["finance"]), m)

    @pytest.mark.parametrize("mutate", [
        lambda m: m.pop("policy_version"), lambda m: m.pop("quarantined"), lambda m: m.pop("org_wide_approved"),
        lambda m: m.update(policy_version=1), lambda m: m.update(sensitivity_rank=0, sensitivity_tier="confidential"),
        lambda m: m.update(role_all=True), lambda m: m.update(needs_review=True), lambda m: m.pop("role_finance"),
        lambda m: m.update(classification_status="banana"),
    ])
    def test_missing_legacy_or_inconsistent_metadata_is_denied(self, mutate):
        m = chunk(["finance"]); mutate(m)
        assert not can(U(["finance"], "restricted"), m)

    def test_org_wide_confidential_and_restricted_cannot_exist(self):
        for tier in ("confidential", "restricted"):
            with pytest.raises(PolicyViolation):
                access_metadata([], tier, scope_all=True, org_wide_approved=True)
            with pytest.raises(PolicyViolation):
                validate_access_state([], tier, scope_all=True, org_wide_approved=True)

    def test_other_invalid_states_cannot_be_written(self):
        bad = [dict(roles=[], tier="internal"),                                                  # live but unowned
               dict(roles=["finance"], tier="internal", scope_all=True, org_wide_approved=True), # all + department
               dict(roles=[], tier="internal", scope_all=True),                                  # all without approval
               dict(roles=["finance"], tier="restricted", quarantined=True),                     # quarantined with roles
               dict(roles=[], tier="internal", quarantined=True),                                # quarantined but not restricted
               dict(roles=["all"], tier="internal")]                                             # 'all' as a role
        for kw in bad:
            with pytest.raises(PolicyViolation):
                validate_access_state(kw.pop("roles"), kw.pop("tier"), **kw)


# ----------------------------------------------------------- the ChromaDB filter == the policy
@pytest.fixture
def corpus(tmp_path):
    col = chromadb.PersistentClient(path=str(tmp_path / "c")).get_or_create_collection("filter_equiv", metadata={"hnsw:space": "cosine"})
    rows = []
    for tier in TIER_RANK:
        for r in ORGANIZATIONAL_ROLES:
            rows.append((f"{r}-{tier}", chunk([r], tier)))
        if tier in ("public", "internal"):
            rows.append((f"all-{tier}", chunk(all_=True, tier=tier)))
        rows.append((f"quarantined-{tier}", chunk(quarantined=True)))
    rows += [("exec+fin", chunk(["executive", "finance"], "internal")), ("legal+exec-conf", chunk(["legal", "executive"], "confidential"))]
    legacy = {"doc_id": "d", "source": "s", "sensitivity_tier": "public", "sensitivity_rank": 0, "needs_review": False, "role_all": True,
              **{role_flag(r): False for r in ORGANIZATIONAL_ROLES}}
    rows.append(("LEGACY", legacy))
    unapproved = chunk(all_=True, tier="public"); unapproved["org_wide_approved"] = False
    rows.append(("all-unapproved", unapproved))
    for i, (n, m) in enumerate(rows):
        col.add(ids=[n], embeddings=[[1.0, float(i % 5), 0.3]], documents=[n], metadatas=[m])
    return col, rows


def test_chroma_filter_agrees_with_policy_for_every_principal(corpus):
    col, rows = corpus
    subsets = [s for k in range(0, 4) for s in itertools.combinations(ORGANIZATIONAL_ROLES, k)]
    n = 0
    for roles in subsets:
        for clr in TIER_RANK:
            for active in (True, False):
                u = U(roles, clr, active)
                got = set(col.get(where=build_access_filter(u))["ids"])
                want = {name for name, m in rows if can(u, m)}
                assert got == want, (roles, clr, active, got ^ want)
                n += 1
    assert n == 336


def test_filter_shape_and_deny_all(corpus):
    col, _ = corpus
    f = build_access_filter(U(["finance"], "internal"))
    assert {"quarantined": False} in f["$and"] and {"sensitivity_rank": {"$lte": 1}} in f["$and"]
    text = json.dumps(f)
    assert text.count('"role_finance": true') == 1 and "role_hr" not in text and "role_executive" not in text
    for u in (U([], "restricted"), U(["finance"], "restricted", False)):
        assert build_access_filter(u) == DENY_ALL_FILTER
        assert col.get(where=build_access_filter(u))["ids"] == []


def test_no_permissive_fallback_in_the_vector_store(tmp_path, embedder):
    from ingestion.vector_store import VectorStore
    vs = VectorStore(persist_dir=str(tmp_path / "v"), collection_name="no_fallback")
    vs.upsert(ids=["a"], embeddings=embedder.embed(["x"]), documents=["x"], metadatas=[chunk(["finance"])])
    for bad in (None, {}):
        with pytest.raises(UnfilteredQueryError):
            vs.query(embedder.embed(["x"])[0], top_k=3, where=bad)
        with pytest.raises(UnfilteredQueryError):
            vs.get_by_filter(bad)
    assert vs.get_by_filter(None, unfiltered=True)           # explicit, greppable administrative opt-out
