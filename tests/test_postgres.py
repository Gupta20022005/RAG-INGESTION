"""The same guarantees on real PostgreSQL (the production database): Alembic migrations, structural constraints,
and an end-to-end login -> upload -> chat flow. Skipped when the embedded server (pgserver) is not installed."""

import json
import os
import subprocess
import sys
import uuid

import pytest

pgserver = pytest.importorskip("pgserver")
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError, DBAPIError

pytestmark = pytest.mark.postgres
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def pg_url(tmp_path_factory):
    srv = pgserver.get_server(str(tmp_path_factory.mktemp("pg")), cleanup_mode="stop")
    yield srv.get_uri().replace("postgresql://", "postgresql+psycopg://")
    srv.cleanup()


def alembic(url, *args):
    r = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT, env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-1500:]
    return r.stdout


@pytest.fixture(scope="module")
def migrated(pg_url):
    alembic(pg_url, "upgrade", "head")
    return pg_url


def test_upgrade_downgrade_upgrade_and_seed(pg_url):
    alembic(pg_url, "upgrade", "head")
    alembic(pg_url, "downgrade", "base")
    alembic(pg_url, "upgrade", "head")
    e = sa.create_engine(pg_url)
    with e.connect() as c:
        assert [r[0] for r in c.execute(sa.text("select name from roles order by name"))] == ["engineering", "executive", "finance", "hr", "legal", "sales"]
    assert "head" in alembic(pg_url, "current") or "0001" in alembic(pg_url, "current")


def test_models_and_migration_agree(migrated):
    """No drift: autogenerate against the migrated database finds nothing to change."""
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from app.db import Base
    import app.models  # noqa: F401
    e = sa.create_engine(migrated)
    with e.connect() as c:
        diff = compare_metadata(MigrationContext.configure(c), Base.metadata)
    assert diff == [], diff


def test_database_rejects_illegal_states(migrated):
    e = sa.create_engine(migrated)
    uid, did = str(uuid.uuid4()), str(uuid.uuid4())
    with e.begin() as c:
        c.execute(sa.text("insert into users(id,email,name,password_hash,is_active,must_change_password,sensitivity_clearance,failed_login_count,created_at,updated_at) "
                          "values (:i,:e,'A','x',true,false,'internal',0,now(),now())"), {"i": uid, "e": f"{uid}@x.com"})
        c.execute(sa.text("insert into documents(id,vector_doc_id,display_name,file_type,size_bytes,origin,status,chunk_count,quarantined_chunk_count,created_at,updated_at) "
                          "values (:d,:v,'d.txt','txt',1,'upload','UPLOADED',0,0,now(),now())"), {"d": did, "v": did})

    def rejected(sql, **p):
        with e.connect() as c:
            try:
                c.execute(sa.text(sql), p); c.commit()
            except (IntegrityError, DBAPIError):
                return True
            return False
    assert rejected("insert into user_roles(user_id,role_name,granted_at) values (:u,'all',now())", u=uid)           # 'all' is not a role
    assert rejected("insert into user_roles(user_id,role_name,granted_at) values (:u,'wizard',now())", u=uid)
    assert rejected("update users set sensitivity_clearance='secret' where id=:u", u=uid)
    assert rejected("insert into user_permissions(user_id,permission,granted_at) values (:u,'root',now())", u=uid)
    pol = ("insert into document_policies(document_id,sensitivity_tier,scope_all,org_wide_approved,quarantined,classification_status,classification_method,"
           "proposed_roles,proposed_scope_all,policy_version,updated_at) values (:d,:t,:a,:ap,:q,:s,'manual','[]',false,2,now())")
    for t, a, ap, q, s in [("confidential", True, True, False, "manual"), ("restricted", True, True, False, "manual"),          # all above INTERNAL
                           ("internal", True, False, False, "manual"), ("internal", False, True, False, "manual"),             # unapproved / approval without scope
                           ("internal", False, False, True, "needs_review"), ("restricted", True, True, True, "needs_review"),  # quarantine not deny-all
                           ("internal", False, False, False, "needs_review"), ("restricted", False, False, True, "manual")]:   # status/quarantine mismatch
        assert rejected(pol, d=did, t=t, a=a, ap=ap, q=q, s=s), (t, a, ap, q, s)
    assert not rejected(pol, d=did, t="internal", a=True, ap=True, q=False, s="manual")


def test_end_to_end_on_postgres(migrated, tmp_path, monkeypatch, embedder):
    from fastapi.testclient import TestClient
    import ingestion.classify as clf
    import query.pipeline as qpm
    from app.db import make_engine, make_session_factory
    from app.main import create_app
    from app.models import AuditLog, Document, User, UserRole
    from app.security import hash_password
    from app.settings import Settings
    from ingestion.pipeline import IngestionPipeline
    from ingestion.vector_store import VectorStore
    from query.pipeline import QueryPipeline

    monkeypatch.setattr(clf, "generate_with_retry", lambda *a, **k: json.dumps({"roles": ["finance"], "tier": "internal", "confidence": 0.95, "reason": "t", "needs_review": False}))
    prompts = []
    monkeypatch.setattr(qpm, "generate_with_retry", lambda prompt, *a, **k: (prompts.append(prompt), "ok")[1])
    monkeypatch.setattr(qpm, "cross_encoder_rerank", lambda q, c, top_k=5: c[:top_k])
    vs = VectorStore(persist_dir=str(tmp_path / "vs"), collection_name="rag_documents")
    sf = make_session_factory(make_engine(migrated))
    settings = Settings(env="test", jwt_secret="p" * 48, database_url=migrated, cookie_secure=False, upload_dir=str(tmp_path / "up"))
    app = create_app(settings, sf, vector_store_factory=lambda: vs,
                     ingestion_factory=lambda: IngestionPipeline(embedder=embedder, vector_store=vs, llm_provider=object(), source_dir=str(tmp_path)),
                     query_pipeline_factory=lambda: QueryPipeline(embedder=embedder, vector_store=vs, top_k=10, enable_query_refinement=False, llm_provider=object()))
    tag = uuid.uuid4().hex[:8]
    with sf() as s:
        for who, role in (("fin", "finance"), ("hr", "hr")):
            u = User(email=f"{who}-{tag}@x.com", name=who.title(), password_hash=hash_password("correct-horse-battery-staple"), sensitivity_clearance="internal")
            s.add(u); s.flush(); s.add(UserRole(user_id=u.id, role_name=role))
        s.commit()
    c = TestClient(app)
    login = lambda who: {"Authorization": "Bearer " + c.post("/api/auth/login", json={"email": f"{who}-{tag}@x.com", "password": "correct-horse-battery-staple"}).json()["access_token"]}
    hf, hh = login("fin"), login("hr")
    r = c.post("/api/documents/upload", headers=hf, files={"file": ("budget.txt", ("Invoice budget revenue accounting ledger PGMARK " * 8).encode(), "text/plain")})
    assert r.status_code == 202
    assert c.get(f"/api/documents/{r.json()['id']}/status", headers=hf).json()["status"] == "COMPLETED"
    assert c.post("/api/chat", headers=hf, json={"message": "PGMARK budget"}).json()["assistant_message"]["sources"]
    n = len(prompts)
    out = c.post("/api/chat", headers=hh, json={"message": "PGMARK budget"}).json()
    assert out["assistant_message"]["sources"] == [] and len(prompts) == n          # HR never reaches the model with Finance content
    hr_ids = {i["id"] for i in c.get("/api/documents", headers=hh).json()["items"]}       # may include other tests' valid org-wide rows
    fin_ids = {i["id"] for i in c.get("/api/documents", headers=hf).json()["items"]}
    assert r.json()["id"] in fin_ids and r.json()["id"] not in hr_ids
    assert c.get(f"/api/documents/{r.json()['id']}", headers=hh).status_code == 404
    with sf() as s:
        assert s.query(AuditLog).filter(AuditLog.action == "chat.query").count() >= 2
