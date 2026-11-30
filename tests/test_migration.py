"""Legacy (policy v1) -> v2 migration: reclassification, quarantine, no-widening, DB agreement,
rollback, crash recovery and retention of the backup."""

import itertools
import json
import os
import shutil

import pytest

from config import ORGANIZATIONAL_ROLES, TIER_RANK
from ingestion.vector_store import VectorStore
from migration import legacy_metadata as mig
from migration.legacy_metadata import MigrationError, run_migration, recover, rollback, finalize, verify_database_agrees
from policy.access import authorize_metadata, parse_chunk_policy
from query.access_control import build_access_filter
from query.auth import User
from tests.conftest import build_legacy_store, old_visibility
from app.models import AuditLog, ClassificationReview, Document


@pytest.fixture
def legacy(tmp_path, embedder):
    vdir, md = tmp_path / "vs", tmp_path / "md"
    docs = build_legacy_store(vdir, embedder, str(md))
    return dict(vdir=str(vdir), md=str(md), docs=docs, journal=str(tmp_path / "journal.json"), report=str(tmp_path / "report.json"), tmp=tmp_path)


def run(legacy, sf, **kw):
    return run_migration(vector_dir=legacy["vdir"], session_factory=sf, md_dir=legacy["md"], journal_path=legacy["journal"],
                         report_path=legacy["report"], **kw)


def outcomes(rep):
    return {d.doc_id: d.outcome for d in rep.documents}


def snapshot(vdir, name="rag_documents"):
    vs = VectorStore(persist_dir=vdir, collection_name=name)
    return {r["id"]: (r["text"], json.dumps(r["metadata"], sort_keys=True)) for r in vs.get_all()}


# ---------------------------------------------------------------------------
def test_dry_run_reports_and_changes_nothing(legacy, session_factory):
    before = snapshot(legacy["vdir"])
    rep = run(legacy, session_factory, apply=False)
    assert rep.mode == "dry-run" and snapshot(legacy["vdir"]) == before
    d, o = legacy["docs"], outcomes(rep)
    assert o[d["fin_retained"]] == o[d["exec_retained"]] == o[d["fin_legal_retained"]] == "retained"
    assert o[d["all_but_hr_clear"]] == "reclassified"
    for k in ("all_public_unowned", "mixed_all_and_exec", "flagged_review", "failsafe_exec", "unapproved_combo", "bad_rank"):
        assert o[d[k]] == "quarantined", k
    assert (rep.documents_total, rep.documents_retained, rep.documents_reclassified, rep.documents_quarantined) == (10, 3, 1, 6)
    assert rep.documents_migrated == 10 and rep.documents_requiring_manual_review == 6 and rep.documents_failed == 0
    assert rep.legacy_org_wide_documents == 3 and rep.legacy_org_wide_chunks == 4
    assert any("demo-token-exec" in p for p in rep.legacy_principals_with_all)
    with session_factory() as s:
        assert s.query(Document).count() == 0                                      # dry-run touches no database


def test_apply_preserves_text_ids_and_removes_every_legacy_org_wide_flag(legacy, session_factory):
    old = snapshot(legacy["vdir"])
    rep = run(legacy, session_factory, apply=True)
    assert rep.mode == "applied" and rep.validation["no_chunk_wider_than_before"] and rep.backup_collection
    new = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents").get_all()
    assert {r["id"] for r in new} == set(old)                                        # same ids
    assert all(r["text"] == old[r["id"]][0] for r in new)                            # same text
    assert all(parse_chunk_policy(r["metadata"]) is not None for r in new)           # every chunk is a valid v2 record
    assert not any(r["metadata"]["role_all"] for r in new)                           # no automatic org-wide survives
    assert not any(r["metadata"]["doc_id"] != r["id"].split("::")[0] for r in new)   # document ids preserved
    q = [r for r in new if r["metadata"]["quarantined"]]
    assert q and all(r["metadata"]["allowed_roles"] == "" and r["metadata"]["sensitivity_rank"] == 3
                     and not any(r["metadata"][f"role_{x}"] for x in ORGANIZATIONAL_ROLES + ["all"]) for r in q)
    # the original is retained, untouched, under the backup name
    assert snapshot(legacy["vdir"], rep.backup_collection) == old


def test_reclassification_never_lowers_tier_and_proposals_are_reviewer_only(legacy, session_factory):
    rep = run(legacy, session_factory, apply=True)
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    c = vs.get_by_doc_id(legacy["docs"]["all_but_hr_clear"])[0]["metadata"]
    assert c["role_hr"] and not c["role_all"] and c["sensitivity_tier"] == "confidential"     # was all/public
    p = vs.get_by_doc_id(legacy["docs"]["all_public_unowned"])[0]["metadata"]
    assert p["quarantined"] and p["proposed_scope_all"] is True and p["proposed_tier"] == "public" and not p["role_all"]
    f = vs.get_by_doc_id(legacy["docs"]["failsafe_exec"])[0]["metadata"]
    assert f["quarantined"] and not f["role_executive"] and set(f["proposed_roles"].split(",")) == {"engineering", "executive"}


def test_database_records_and_agreement(legacy, session_factory):
    rep = run(legacy, session_factory, apply=True)
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    with session_factory() as s:
        assert s.query(Document).count() == 10
        assert s.query(ClassificationReview).filter_by(status="pending").count() == 6      # one per quarantined document
        assert verify_database_agrees(s, vs) == []
        doc = s.query(Document).filter_by(vector_doc_id=legacy["docs"]["all_public_unowned"]).one()
        assert doc.status == "NEEDS_REVIEW" and doc.policy.quarantined and doc.policy.roles == [] and not doc.policy.scope_all
        ok = s.query(Document).filter_by(vector_doc_id=legacy["docs"]["fin_retained"]).one()
        assert ok.status == "COMPLETED" and ok.policy.roles == ["finance"] and ok.policy.sensitivity_tier == "internal"
        assert s.query(AuditLog).filter(AuditLog.action.like("migration.document_%")).count() == 10
        # tamper: make Chroma wider than the DB -> the agreement check must notice
        cid = f"{legacy['docs']['fin_retained']}::chunk-0"
        m = vs._collection.get(ids=[cid])["metadatas"][0]; m["role_hr"] = True
        vs._collection.update(ids=[cid], metadatas=[m])
        assert any("not granted" in p for p in verify_database_agrees(s, vs))


def test_no_principal_can_see_more_after_migration(legacy, session_factory):
    old = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents").get_all()
    run(legacy, session_factory, apply=True)
    new = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents").get_all()
    old_by_id = {r["id"]: r["metadata"] for r in old}
    subsets = [c for k in range(1, 3) for c in itertools.combinations(ORGANIZATIONAL_ROLES, k)]
    checked = 0
    for roles in subsets:
        for clr in TIER_RANK:
            u = User("u", list(roles), clr, True)
            for r in new:
                if authorize_metadata(u, r["metadata"]).allowed:
                    assert old_visibility(old_by_id[r["id"]], roles, TIER_RANK[clr]), (roles, clr, r["id"])
                    checked += 1
    assert checked > 0


def test_legacy_vectors_are_invisible_to_the_new_filter_until_migrated(legacy):
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    everyone = User("x", list(ORGANIZATIONAL_ROLES), "restricted", True)
    assert vs._collection.get(where=build_access_filter(everyone))["ids"] == []


def test_failure_while_staging_leaves_original_and_database_untouched_and_rerun_succeeds(legacy, session_factory):
    before = snapshot(legacy["vdir"])
    calls = {"n": 0}
    def boom(point):
        if point == "during_staging":
            raise RuntimeError("simulated crash")
    with pytest.raises(RuntimeError):
        run(legacy, session_factory, apply=True, fault=boom)
    assert snapshot(legacy["vdir"]) == before
    import chromadb
    assert [c.name for c in chromadb.PersistentClient(path=legacy["vdir"]).list_collections()] == ["rag_documents"]   # staging discarded
    with session_factory() as s:
        assert s.query(Document).count() == 0
    assert json.load(open(legacy["journal"]))["state"] == "rolled_back"
    assert run(legacy, session_factory, apply=True).mode == "applied"                # idempotent re-run


def test_validation_failure_aborts_before_any_swap(legacy, session_factory, monkeypatch):
    """If a planner bug ever produced a WIDER chunk, validation must refuse the swap."""
    real = mig.plan_document
    def widening(doc_id, rows, md_dir, mid):
        d, metas = real(doc_id, rows, md_dir, mid)
        if d.source == "finance_report.txt":
            for m in metas:
                m["role_hr"] = True; m["allowed_roles"] = "finance,hr"
        return d, metas
    monkeypatch.setattr(mig, "plan_document", widening)
    before = snapshot(legacy["vdir"])
    with pytest.raises(MigrationError):
        run(legacy, session_factory, apply=True)
    assert snapshot(legacy["vdir"]) == before
    with session_factory() as s:
        assert s.query(Document).count() == 0


def test_crash_after_database_commit_is_recoverable(legacy, session_factory):
    def crash(point):
        if point == "after_db_commit":
            raise RuntimeError("power loss")
    with pytest.raises(RuntimeError):
        run(legacy, session_factory, apply=True, fault=crash)
    assert json.load(open(legacy["journal"]))["state"] == "db_committed"
    msg = recover(vector_dir=legacy["vdir"], journal_path=legacy["journal"])
    assert "completed" in msg
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    assert all(parse_chunk_policy(r["metadata"]) for r in vs.get_all())
    with session_factory() as s:
        assert verify_database_agrees(s, vs) == []


def test_crash_between_the_two_renames_is_recoverable(legacy, session_factory):
    before = snapshot(legacy["vdir"])
    def crash(point):
        if point == "after_backup_rename":
            raise RuntimeError("crash mid-swap")
    with pytest.raises(RuntimeError):
        run(legacy, session_factory, apply=True, fault=crash)
    import chromadb
    raw = chromadb.PersistentClient(path=legacy["vdir"])           # NOT VectorStore: its constructor would re-create the collection
    assert "rag_documents" not in [c.name for c in raw.list_collections()]            # the dangerous window
    del raw
    recover(vector_dir=legacy["vdir"], journal_path=legacy["journal"])
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    assert vs.count() == len(before)
    assert all(parse_chunk_policy(r["metadata"]) for r in vs.get_all())


def test_recovery_survives_the_app_auto_creating_an_empty_live_collection(legacy, session_factory):
    before = snapshot(legacy["vdir"])
    def crash(point):
        if point == "after_backup_rename":
            raise RuntimeError("crash mid-swap")
    with pytest.raises(RuntimeError):
        run(legacy, session_factory, apply=True, fault=crash)
    VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")          # app starts: get_or_create -> empty collection
    recover(vector_dir=legacy["vdir"], journal_path=legacy["journal"])
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    assert vs.count() == len(before) and all(parse_chunk_policy(r["metadata"]) for r in vs.get_all())


def test_rollback_after_completion_restores_legacy_and_removes_db_records(legacy, session_factory):
    before = snapshot(legacy["vdir"])
    run(legacy, session_factory, apply=True)
    rollback(vector_dir=legacy["vdir"], session_factory=session_factory, journal_path=legacy["journal"])
    assert snapshot(legacy["vdir"]) == before
    with session_factory() as s:
        assert s.query(Document).count() == 0
        assert s.query(AuditLog).filter_by(action="migration.rolled_back").count() == 1


def test_finalize_requires_a_completed_migration_and_deletes_only_the_backup(legacy, session_factory):
    with pytest.raises(MigrationError):
        finalize(vector_dir=legacy["vdir"], journal_path=legacy["journal"])
    rep = run(legacy, session_factory, apply=True)
    finalize(vector_dir=legacy["vdir"], journal_path=legacy["journal"])
    import chromadb
    assert [c.name for c in chromadb.PersistentClient(path=legacy["vdir"]).list_collections()] == ["rag_documents"]
    with pytest.raises(MigrationError):
        rollback(vector_dir=legacy["vdir"], session_factory=session_factory, journal_path=legacy["journal"])


def test_a_planning_error_quarantines_the_document_and_is_reported(legacy, session_factory, monkeypatch):
    real = mig.plan_document
    def flaky(doc_id, rows, md_dir, mid):
        if rows[0]["metadata"]["source"] == "finance_report.txt":
            raise ValueError("boom")
        return real(doc_id, rows, md_dir, mid)
    monkeypatch.setattr(mig, "plan_document", flaky)
    rep = run(legacy, session_factory, apply=True)
    d = next(x for x in rep.documents if x.source == "finance_report.txt")
    assert d.failed and d.outcome == "quarantined" and rep.documents_failed == 1
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    assert all(c["metadata"]["quarantined"] for c in vs.get_by_doc_id(d.doc_id))


def test_documents_ingested_by_new_code_before_migration_are_copied_untouched(legacy, session_factory, embedder):
    from ingestion.metadata import attach_metadata
    vs = VectorStore(persist_dir=legacy["vdir"], collection_name="rag_documents")
    enriched = attach_metadata([{"text": "new finance doc", "page": None, "section": None, "chunk_index": 0}], "x/new.txt",
                               allowed_roles="finance", sensitivity_tier="internal", doc_id="newdoc0000000001", source="new.txt")
    vs.upsert(ids=[enriched[0]["id"]], embeddings=embedder.embed(["new finance doc"]), documents=["new finance doc"],
              metadatas=[enriched[0]["metadata"]])
    rep = run(legacy, session_factory, apply=True)
    assert rep.documents_already_v2 == 1 and rep.documents_migrated == 10
    with session_factory() as s:
        assert s.query(Document).filter_by(vector_doc_id="newdoc0000000001").one().status == "COMPLETED"


def test_employee_principals_cannot_carry_all_in_the_database(session_factory):
    import uuid
    from sqlalchemy.exc import IntegrityError
    from app.models import User as DBUser, UserRole
    with session_factory() as s:
        u = DBUser(email="a@example.com", name="A", password_hash="x")
        s.add(u); s.commit()
        s.add(UserRole(user_id=u.id, role_name="all"))
        with pytest.raises(IntegrityError):
            s.commit()


@pytest.mark.skipif(not os.path.exists(os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "vector_store")),
                    reason="the project's real legacy vector store is not present")
def test_real_legacy_collection_migrates_safely(tmp_path, session_factory):
    root = os.path.dirname(os.path.dirname(__file__))
    vdir = str(tmp_path / "vs")
    shutil.copytree(os.path.join(root, "data", "vector_store"), vdir)
    old = {r["id"]: r for r in VectorStore(persist_dir=vdir, collection_name="rag_documents").get_all()}
    if not old:
        pytest.skip("empty legacy store")
    rep = run_migration(vector_dir=vdir, session_factory=session_factory, md_dir=os.path.join(root, "data", "extracted_markdown"),
                        journal_path=str(tmp_path / "j.json"), report_path=str(tmp_path / "r.json"), apply=True)
    assert rep.mode == "applied" and rep.documents_failed == 0
    assert rep.documents_retained + rep.documents_reclassified + rep.documents_quarantined == rep.documents_total
    new = VectorStore(persist_dir=vdir, collection_name="rag_documents").get_all()
    assert len(new) == len(old) and not any(r["metadata"]["role_all"] for r in new)
    assert all(r["text"] == old[r["id"]]["text"] for r in new)
    for roles in itertools.combinations(ORGANIZATIONAL_ROLES, 1):
        for clr in TIER_RANK:
            u = User("u", list(roles), clr, True)
            for r in new:
                if authorize_metadata(u, r["metadata"]).allowed:
                    assert old_visibility(old[r["id"]]["metadata"], roles, TIER_RANK[clr])
    with session_factory() as s:
        assert verify_database_agrees(s, VectorStore(persist_dir=vdir, collection_name="rag_documents")) == []
