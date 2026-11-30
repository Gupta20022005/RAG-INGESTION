import hashlib
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.bootstrap import create_schema, seed_roles
from app.db import make_engine, make_session_factory
from config import ORGANIZATIONAL_ROLES, TIER_RANK, role_flag


class FakeEmbedder:
    """Deterministic bag-of-words hashing embedder: similar words => similar vectors, so retrieval is
    meaningful in tests without downloading a model."""
    DIM = 64

    def embed(self, texts):
        out = []
        for t in texts:
            v = [0.0] * self.DIM
            for w in re.findall(r"[a-z0-9]+", t.lower()):
                v[int(hashlib.md5(w.encode()).hexdigest(), 16) % self.DIM] += 1.0
            n = sum(x * x for x in v) ** 0.5 or 1.0
            out.append([x / n for x in v])
        return out


@pytest.fixture
def embedder():
    return FakeEmbedder()


@pytest.fixture
def session_factory(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path}/test.db")
    create_schema(engine)
    sf = make_session_factory(engine)
    with sf() as s:
        seed_roles(s)
    yield sf
    engine.dispose()


def legacy_meta(doc_id, source, roles=(), tier="internal", all_=False, needs_review=False, method="rules", override=False, page=1):
    """Chunk metadata exactly as policy v1 wrote it (NO policy_version / quarantined / org_wide_approved)."""
    m = {"doc_id": doc_id, "source": source, "page": page, "section": "", "ingested_at": "2026-01-01T00:00:00+00:00",
         "classification_method": method, "chunk_override": override, "needs_review": needs_review,
         "allowed_roles": "all" if all_ else ",".join(roles), "sensitivity_tier": tier, "sensitivity_rank": TIER_RANK[tier],
         "role_all": all_}
    for r in ORGANIZATIONAL_ROLES:
        m[role_flag(r)] = r in roles
    return m


HR_TEXT = "Employee performance review and appraisal. Disciplinary action and grievance handling. Confidential. " * 3
VAGUE = "Quarterly notes about the new initiative and general discussion topics. " * 3
FIN = "Invoice budget revenue accounting audit ledger expense. Internal draft. " * 3


def build_legacy_store(path, embedder, md_dir=None):
    """A small policy-v1 collection covering every migration outcome. Returns {label: doc_id}."""
    from ingestion.vector_store import VectorStore
    vs = VectorStore(persist_dir=str(path), collection_name="rag_documents")
    docs = {}
    def add(label, source, metas_texts):
        doc_id = hashlib.sha1(label.encode()).hexdigest()[:16]
        docs[label] = doc_id
        ids, texts, metas = [], [], []
        for i, (text, kw) in enumerate(metas_texts):
            ids.append(f"{doc_id}::chunk-{i}"); texts.append(text)
            metas.append(legacy_meta(doc_id, source, **kw))
        vs.upsert(ids=ids, embeddings=embedder.embed(texts), documents=texts, metadatas=metas)
        return doc_id
    add("fin_retained", "finance_report.txt", [(FIN, dict(roles=["finance"], tier="internal")), (FIN + " more", dict(roles=["finance"], tier="confidential"))])
    add("exec_retained", "board_note.txt", [("Board strategy memo executive summary.", dict(roles=["executive"], tier="restricted"))])
    add("fin_legal_retained", "contract_budget.txt", [("Contract budget review.", dict(roles=["finance", "legal"], tier="confidential"))])
    add("all_public_unowned", "press_release.txt", [("Press release and public announcement. Marketing brochure.", dict(all_=True, tier="public")),
                                                    ("Brochure about our products.", dict(all_=True, tier="public"))])
    d = add("all_but_hr_clear", "staff_review_process.txt", [(HR_TEXT, dict(all_=True, tier="public"))])
    if md_dir:
        os.makedirs(md_dir, exist_ok=True)
        open(os.path.join(md_dir, f"{d}_staff_review_process.md"), "w").write(HR_TEXT)
    add("mixed_all_and_exec", "agm_notice.txt", [("Notice of the annual general meeting.", dict(all_=True, tier="public")),
                                                 ("Board resolutions.", dict(roles=["executive"], tier="confidential", override=True))])
    add("flagged_review", "appraisal.txt", [("Annual performance appraisal.", dict(roles=["engineering"], tier="internal", needs_review=True))])
    add("failsafe_exec", "deploy.txt", [("Production deployment procedure.", dict(roles=["engineering", "executive"], tier="confidential", needs_review=True, method="failsafe"))])
    add("unapproved_combo", "odd.txt", [("Some text.", dict(roles=["engineering", "sales"], tier="internal"))])
    add("bad_rank", "bad.txt", [("Text.", {**dict(roles=["finance"], tier="internal")})])
    # corrupt one rank to prove inconsistent legacy tier/rank is quarantined, not trusted
    cid = f"{docs['bad_rank']}::chunk-0"
    m = vs._collection.get(ids=[cid])["metadatas"][0]; m["sensitivity_rank"] = 0
    vs._collection.update(ids=[cid], metadatas=[m])
    return docs


def old_visibility(meta, user_roles, clearance_rank):
    """The OLD (v1) semantics, for the no-widening property: any role flag match or role_all, within clearance."""
    if meta.get("needs_review") is True:
        return False
    if meta["sensitivity_rank"] > clearance_rank:
        return False
    return bool(meta.get("role_all") is True or any(meta.get(role_flag(r)) is True for r in user_roles))


# ===========================================================================
# API harness
# ===========================================================================
import json as _json
import uuid as _uuid

from fastapi.testclient import TestClient

PASSWORD = "correct-horse-battery-staple"


class World:
    """A running app on SQLite + a temp ChromaDB, with scripted LLMs. `prompts` records every prompt that
    reached the ANSWER model, so tests can assert unauthorized text never did."""

    def __init__(self, app, client, session_factory, vs, embedder, settings, clf_llm, prompts, reranker_inputs):
        self.app, self.client, self.sf, self.vs = app, client, session_factory, vs
        self.embedder, self.settings, self.clf_llm = embedder, settings, clf_llm
        self.prompts, self.reranker_inputs = prompts, reranker_inputs

    # -- users ---------------------------------------------------------------
    def make_user(self, email, roles=(), clearance="internal", perms=(), active=True, must_change=False, name=None):
        from app.models import User, UserPermission, UserRole
        from app.security import hash_password
        with self.sf() as s:
            u = User(email=email.lower(), name=name or email.split("@")[0].title() + " Tester", password_hash=hash_password(PASSWORD),
                     sensitivity_clearance=clearance, is_active=active, must_change_password=must_change)
            s.add(u); s.flush()
            for r in roles: s.add(UserRole(user_id=u.id, role_name=r))
            for p in perms: s.add(UserPermission(user_id=u.id, permission=p))
            s.commit()
            return str(u.id)

    def login(self, email, password=PASSWORD, client=None):
        c = client or self.client
        r = c.post("/api/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    def client_for(self, email):
        """A separate cookie jar + headers for one user."""
        c = TestClient(self.app)
        return c, self.login(email, client=c)

    def set_user(self, user_id, **fields):
        from app.models import User, UserRole
        with self.sf() as s:
            u = s.get(User, _uuid.UUID(user_id))
            roles = fields.pop("roles", None)
            for k, v in fields.items(): setattr(u, k, v)
            if roles is not None:
                u.role_links.clear(); s.flush()
                for r in roles: u.role_links.append(UserRole(user_id=u.id, role_name=r))
            s.commit()

    # -- documents -----------------------------------------------------------
    def upload(self, headers, name, text, declared_scope=None, client=None, llm_reply=None):
        if llm_reply is not None: self.clf_llm.reply = llm_reply
        data = {"declared_scope": declared_scope} if declared_scope else {}
        return (client or self.client).post("/api/documents/upload", headers=headers, data=data,
                                            files={"file": (name, text.encode() if isinstance(text, str) else text, "text/plain")})

    def chat(self, headers, message, conversation_id=None, client=None):
        body = {"message": message}
        if conversation_id: body["conversation_id"] = str(conversation_id)
        return (client or self.client).post("/api/chat", headers=headers, json=body)

    def audit_actions(self, action=None):
        from app.models import AuditLog
        with self.sf() as s:
            q = s.query(AuditLog)
            if action: q = q.filter_by(action=action)
            return [(a.action, a.details, str(a.actor_id) if a.actor_id else None) for a in q.order_by(AuditLog.id)]

    @staticmethod
    def context_of(prompt):
        """Only the retrieved-context part of a prompt (the user's own question is excluded: it may name anything)."""
        return prompt.split("Context:\n", 1)[1].rsplit("\n\nQuestion: ", 1)[0] if "Context:\n" in prompt else ""

    @property
    def contexts(self):
        return [self.context_of(p) for p in self.prompts]

    @property
    def all_prompt_text(self):
        """Everything that ever reached the answer model as retrieved CONTEXT."""
        return "\n".join(self.contexts)


@pytest.fixture
def world(tmp_path, monkeypatch, embedder, session_factory):
    import ingestion.classify as clf
    import query.pipeline as qpm
    from app.main import create_app
    from app.settings import Settings
    from ingestion.pipeline import IngestionPipeline
    from ingestion.vector_store import VectorStore
    from query.pipeline import QueryPipeline
    from query.llm_providers import LLMError

    class Scripted:
        reply = LLMError("classifier offline")
        def __call__(self, prompt, provider, max_retries=2):
            if isinstance(self.reply, Exception): raise self.reply
            return self.reply
    clf_llm = Scripted()
    monkeypatch.setattr(clf, "generate_with_retry", clf_llm)

    prompts = []
    def answer(prompt, provider, *a, **k):
        prompts.append(prompt); return "ANSWER: based on the provided context."
    monkeypatch.setattr(qpm, "generate_with_retry", answer)
    reranker_inputs = []
    def stub_rerank(query_text, candidates, top_k=5):
        reranker_inputs.append([c["id"] for c in candidates]); return candidates[:top_k]
    monkeypatch.setattr(qpm, "cross_encoder_rerank", stub_rerank)

    vs = VectorStore(persist_dir=str(tmp_path / "vs_api"), collection_name="rag_documents")
    settings = Settings(env="test", jwt_secret="t" * 48, database_url="sqlite://", cookie_secure=False,
                        upload_dir=str(tmp_path / "uploads"), max_upload_bytes=200_000, max_failed_logins=3, lockout_minutes=15)
    app = create_app(settings, session_factory, vector_store_factory=lambda: vs,
                     ingestion_factory=lambda: IngestionPipeline(embedder=embedder, vector_store=vs, llm_provider=object(), source_dir=str(tmp_path)),
                     query_pipeline_factory=lambda: QueryPipeline(embedder=embedder, vector_store=vs, top_k=20, enable_query_refinement=False,
                                                                  enable_hybrid_retrieval=True, llm_provider=object()))
    client = TestClient(app)
    yield World(app, client, session_factory, vs, embedder, settings, clf_llm, prompts, reranker_inputs)
    from query.auth import set_authenticator
    set_authenticator(None)


@pytest.fixture(autouse=True)
def _fast_password_hashing(request, monkeypatch):
    """Argon2 at production cost makes API tests slow. Swap in a cheap profile (same algorithm) everywhere except the
    test that pins the production parameters."""
    if request.node.get_closest_marker("real_argon2"):
        return
    import app.security as sec
    from argon2 import PasswordHasher
    cheap = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    monkeypatch.setattr(sec, "_ph", cheap)
    monkeypatch.setattr(sec, "_DUMMY_HASH", cheap.hash("dummy-password-for-constant-time-checks"))


@pytest.fixture(autouse=True)
def _isolate_extracted_markdown(tmp_path, monkeypatch):
    """Ingestion saves every document's extracted text under MARKDOWN_DIR. Never let tests write into the real data dir."""
    import ingestion.markdown_extract as me
    monkeypatch.setattr(me, "MARKDOWN_DIR", str(tmp_path / "extracted_markdown"))
