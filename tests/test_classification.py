"""
Rules-first classification, chunk inheritance with restrictive-only validation, multi-role
storage, quarantine, and access enforcement — asserting the CORRECTED policy (v2):

  * 'all' is a document scope that only explicit declaration + approval can assign;
  * nothing falls back to Executive or to org-wide;
  * unknown ownership => quarantine, unknown sensitivity => RESTRICTED;
  * Executive has no automatic departmental access.

Run either way, from the project root:
    python -m tests.test_classification        (prints every check)
    pytest tests/test_classification.py

No network, no real LLM, no embedding model: the LLM is a scripted fake and embeddings a
deterministic stand-in. This proves the LOGIC (routing, failure handling, access control); it
says nothing about how accurate the keyword lists or a real LLM would be on your documents.
"""

import json
import os
import random
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ingestion.classify as clf
from ingestion.classify import classify_document, validate_chunk, DocumentClassification
from ingestion.metadata import attach_metadata, make_doc_id
from ingestion.pipeline import IngestionPipeline
from ingestion.vector_store import VectorStore
from query.llm_providers import LLMError
from query.pipeline import QueryPipeline
from config import TIER_RANK, SENSITIVITY_TIERS, ORGANIZATIONAL_ROLES
from query.access_control import build_access_filter
from query.auth import User

PROVIDER = object()


class FakeEmbedder:
    def embed(self, texts):
        return [[float((hash(t) >> i) % 100) / 100 for i in range(8)] for t in texts]


class ScriptedLLM:
    """Replaces generate_with_retry inside ingestion.classify."""
    def __init__(self):
        self.calls, self.reply = 0, LLMError("no reply scripted")

    def __call__(self, prompt, provider, max_retries=2):
        self.calls += 1
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def js(roles, tier, conf=0.9, review=False, reason="because"):
    return json.dumps({"roles": roles, "tier": tier, "confidence": conf, "reason": reason, "needs_review": review})


HR_TEXT = "Employee performance review and appraisal. Disciplinary action and grievance handling. Confidential. " * 3
PAYROLL_TEXT = "Payroll and salary budget. Employee compensation and benefits. Payroll audit ledger. Confidential. " * 3
VAGUE_TEXT = "Quarterly notes about the new initiative and general discussion topics. " * 3
PUBLIC_TEXT = "Press release and public announcement. Marketing brochure. " * 3


def run() -> int:
    PASSED, FAILED = [], []
    llm = ScriptedLLM()
    import ingestion.markdown_extract as _me
    _md_tmp = tempfile.mkdtemp()
    saved_md, _me.MARKDOWN_DIR = _me.MARKDOWN_DIR, _md_tmp        # never write into the real data dir
    saved = clf.generate_with_retry
    clf.generate_with_retry = llm
    import query.pipeline as qpm
    saved_q = qpm.generate_with_retry

    def check(name, cond, detail=""):
        (PASSED if cond else FAILED).append(name)
        print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"   [{detail}]" if detail and not cond else ""))

    def doc(text, name="doc.txt", reply=None, **kw):
        llm.calls, llm.reply = 0, (reply if reply is not None else LLMError("down"))
        return classify_document(text, name, PROVIDER, **kw)

    def is_quarantine(d):
        return d.needs_review and d.roles == [] and not d.scope_all and d.tier == "restricted"

    try:
        # ------------------------------------------------------------ routing
        print("\nRules first, LLM only when needed")
        d = doc(HR_TEXT)
        check("clear rules accepted without calling the LLM", d.method == "rules" and llm.calls == 0, f"{d.method}/{llm.calls}")
        check("rules gave HR + confidential", d.roles == ["hr"] and d.tier == "confidential", f"{d.roles}/{d.tier}")

        d = doc(PAYROLL_TEXT)
        check("multiple valid roles are NOT treated as ambiguity",
              d.method == "rules" and set(d.roles) == {"finance", "hr"} and llm.calls == 0, f"{d.method}/{d.roles}/{llm.calls}")

        d = doc(VAGUE_TEXT, reply=js(["sales"], "internal"))
        check("LLM role without minimum keyword evidence is returned as none for review",
              d.method == "llm" and llm.calls == 1 and is_quarantine(d) and d.proposed_roles == ["sales"],
              f"{d.method}/{llm.calls}/{d.roles}/{d.proposed_roles}")

        conflict = "Litigation settlement counsel. Sales pipeline quota prospect deal renewal. Internal draft. " * 3
        d = doc(conflict, reply=js(["legal"], "confidential"))
        check("policy-conflicting rule roles (legal+sales) -> LLM",
              d.method == "llm" and llm.calls == 1 and d.rule_status == "conflict", f"{d.method}/{d.rule_status}")

        partial = "Invoice budget revenue accounting audit ledger expense. " * 3     # roles known, no tier keywords
        d = doc(partial, reply=js(["finance"], "internal"))
        check("roles known but tier unknown (partial) -> LLM", d.method == "llm" and d.rule_status == "partial")

        # ------------------------------------------------------------ org-wide scope is never inferred
        print("\n'all' is never inferred (policy v2)")
        d = doc(PUBLIC_TEXT)
        check("public-looking material with no role is NOT org-wide: unresolved -> LLM asked", llm.calls == 1 and not d.scope_all)
        check("...and with the LLM down it is quarantined, proposal recorded for the reviewer",
              is_quarantine(d) and d.proposed_scope_all and d.proposed_tier == "public" and "all" not in d.roles, f"{d.roles}/{d.tier}")

        d = doc(PUBLIC_TEXT, reply=js(["finance"], "public"))
        check("PUBLIC sensitivity does not imply org-wide or prove Finance ownership",
              is_quarantine(d) and d.proposed_roles == ["finance"] and not d.scope_all, f"{d.roles}/{d.tier}")

        d = doc(VAGUE_TEXT, reply=js(["all"], "public"))
        check("LLM answering 'all' is only a PROPOSAL -> quarantined", is_quarantine(d) and d.proposed_scope_all, f"{d.roles}")

        d = doc(PUBLIC_TEXT, declared_scope="all", org_wide_approved=False)
        check("declared org-wide but NOT approved -> quarantined", is_quarantine(d) and d.proposed_scope_all)
        d = doc(PUBLIC_TEXT, declared_scope="all", org_wide_approved=True)
        check("declared org-wide AND approved, PUBLIC -> live org-wide scope with no departmental roles",
              d.scope_all and d.org_wide_approved and d.roles == [] and d.tier == "public" and not d.needs_review, f"{d}")
        NOTICE = "Staff notice about the office move and parking arrangements. " * 3        # no tier keywords at all
        d = doc(NOTICE, declared_scope="all", org_wide_approved=True)
        check("declared org-wide + approved, but sensitivity UNKNOWN (no tier evidence, LLM down) -> RESTRICTED -> quarantined",
              is_quarantine(d) and d.proposed_scope_all and d.proposed_tier is None, f"{d.roles}/{d.tier}")
        d = doc(NOTICE, reply=js([], "internal"), declared_scope="all", org_wide_approved=True)
        check("declared org-wide AND approved, INTERNAL (tier from LLM) -> allowed",
              d.scope_all and d.tier == "internal" and d.method == "llm" and not d.needs_review, f"{d.tier}")
        d = doc("Confidential agreement and settlement with counsel. Privileged. " * 3, declared_scope="all", org_wide_approved=True)
        check("org-wide + CONFIDENTIAL is never allowed: quarantined, not widened, not converted to Executive",
              is_quarantine(d) and "executive" not in d.roles and d.proposed_scope_all, f"{d.roles}/{d.tier}")
        d = doc("Merger and acquisition plan. Do not distribute. Privileged. " * 3, declared_scope="all", org_wide_approved=True)
        check("org-wide + RESTRICTED -> quarantined", is_quarantine(d))
        try:
            doc(PUBLIC_TEXT, declared_scope="everyone")
            check("invalid declared_scope rejected", False)
        except ValueError:
            check("invalid declared_scope rejected", True)

        # ------------------------------------------------------------ failures
        print("\nFailures QUARANTINE; nothing widens, nothing becomes Executive")
        d = doc(VAGUE_TEXT)
        check("LLM down + ownership unknown -> deny-all quarantine (was: executive/restricted)",
              d.method == "failsafe" and is_quarantine(d) and "executive" not in d.roles, f"{d.roles}/{d.tier}")

        d = doc(partial)
        check("LLM down + roles known but tier unknown -> quarantined at RESTRICTED, proposal kept for review",
              is_quarantine(d) and d.proposed_roles == ["finance"], f"{d.roles}/{d.tier}/{d.proposed_roles}")

        d = doc(conflict)
        check("LLM down + conflicting roles -> manual review, NOT narrowed to one role",
              is_quarantine(d) and set(d.proposed_roles) >= {"legal", "sales"} and d.roles == [], f"{d.roles}/{d.proposed_roles}")

        d = doc(VAGUE_TEXT, reply="I think this is about sales, not sure")
        check("unparseable LLM reply -> quarantine", d.method == "failsafe" and is_quarantine(d))

        d = doc(VAGUE_TEXT, reply=js(["wizard"], "internal"))
        check("LLM invents a role -> rejected, quarantine", is_quarantine(d))

        d = doc(VAGUE_TEXT, reply=js([], "internal", conf=0.4, review=True))
        check("LLM names no owner -> quarantine", is_quarantine(d))

        d = doc(VAGUE_TEXT, reply=js(["sales"], "internal", conf=0.3))
        check("unsure LLM (low confidence) -> quarantine; advisory tier escalated",
              is_quarantine(d) and d.proposed_tier == "confidential" and d.proposed_roles == ["sales"], f"{d.proposed_tier}")

        d = doc(VAGUE_TEXT, reply=js(["sales"], "internal", conf=0.95, review=True))
        check("high confidence cannot replace missing department evidence",
              is_quarantine(d) and d.proposed_roles == ["sales"])
        d = doc(VAGUE_TEXT, reply=js(["sales"], "internal", conf=0.6, review=True))
        check("LLM asks for review at moderate confidence -> quarantine", is_quarantine(d))

        d = doc(VAGUE_TEXT, reply=js(["all"], "confidential"))
        check("LLM: 'all' + confidential -> quarantine, NEVER executive", is_quarantine(d) and "executive" not in d.roles)

        d = doc(VAGUE_TEXT, reply=js(["engineering", "sales"], "internal"))
        check("unapproved role combination is flagged, not silently narrowed",
              is_quarantine(d) and set(d.proposed_roles) == {"engineering", "sales"}, f"{d.roles}")

        d = doc(VAGUE_TEXT, reply=js(["hr", "finance", "legal"], "internal"))
        check("too many roles is flagged, not silently truncated", is_quarantine(d), f"{d.roles}")

        d = doc(VAGUE_TEXT, reply=js(["hr", "finance"], "confidential"))
        check("approved role pairs still need evidence for the primary department",
              is_quarantine(d) and d.proposed_roles == ["hr", "finance"])

        d = doc(VAGUE_TEXT, reply="Sure!\n```json\n" + js(["legal"], "restricted") + "\n```")
        check("JSON wrapped in prose/code fence parses, then fails unsupported role evidence",
              d.method == "llm" and is_quarantine(d) and d.proposed_roles == ["legal"])

        d = doc("Merger and acquisition strategy. Do not distribute. " * 3, reply=js(["executive"], "internal"))
        check("keyword floor: LLM cannot undercut strong sensitivity evidence", TIER_RANK[d.tier] >= TIER_RANK["confidential"], f"{d.tier}")

        # ------------------------------------------------------------ chunk validation
        print("\nChunk validation: inherit, then tighten only")
        org = DocumentClassification([], "public", "rules", None, "t", False, scope_all=True, org_wide_approved=True)
        cc = validate_chunk("Employee record. SSN 123-45-6789 on file.", org)
        check("SSN in an org-wide chunk -> that chunk is QUARANTINED (not executive, not left org-wide)",
              cc.quarantined and cc.roles == [] and not cc.scope_all and cc.overridden, f"{cc}")
        cc = validate_chunk("Opening hours are 9 to 5.", org)
        check("benign chunk inherits org-wide unchanged", cc.scope_all and cc.tier == "public" and not cc.overridden and not cc.quarantined)
        cc = validate_chunk("Anything at all.", DocumentClassification([], "restricted", "failsafe", None, "t", True))
        check("a quarantined document quarantines every chunk", cc.quarantined)

        dept = DocumentClassification(["hr", "finance"], "internal", "rules", None, "t", False)
        cc = validate_chunk("Account number 123456789012 for the finance ledger audit budget and invoice.", dept)
        check("sensitive chunk raises tier and narrows multi-role doc", cc.tier == "confidential" and cc.roles == ["finance"], f"{cc.roles}/{cc.tier}")
        cc = validate_chunk("The api key = sk_live_abcdef123456 was rotated.", DocumentClassification(["engineering"], "internal", "rules", None, "t", False))
        check("credential in a chunk -> restricted", cc.tier == "restricted")

        random.seed(7)
        snippets = ["salary payroll", "SSN 123-45-6789", "press release", "do not distribute", "api = 1", "hello world",
                    "litigation settlement counsel", "confidential memo board merger", "account number 123456789012", "PAN ABCDE1234F"]
        role_sets = [None, ["hr"], ["finance"], ["hr", "finance"], ["legal", "executive"], ["engineering"]]
        violations = 0
        for _ in range(500):
            rs = random.choice(role_sets)
            tier = random.choice(SENSITIVITY_TIERS)
            if rs is None:
                tier = random.choice(["public", "internal"])                    # org-wide may not exceed internal
                base = DocumentClassification([], tier, "rules", None, "t", False, scope_all=True, org_wide_approved=True)
            else:
                base = DocumentClassification(rs, tier, "rules", None, "t", False)
            r = validate_chunk(" ".join(random.sample(snippets, random.randint(1, 4))), base)
            if r.quarantined:
                ok = r.roles == [] and not r.scope_all
            else:
                ok = (TIER_RANK[r.tier] >= TIER_RANK[base.tier] and set(r.roles) <= set(base.roles)
                      and (r.scope_all == base.scope_all)
                      and (not r.scope_all or TIER_RANK[r.tier] <= TIER_RANK["internal"])
                      and "executive" not in set(r.roles) - set(base.roles) and (r.scope_all or r.roles))
            violations += not ok
        check("500 random chunks: tier never lower, audience never wider, org-wide never above INTERNAL", violations == 0, f"{violations} violations")

        # ------------------------------------------------------------ metadata
        print("\nMetadata contract")
        chunks = [{"text": "plain text", "page": None, "section": None, "chunk_index": 0}]
        m = attach_metadata(chunks, "x/doc.txt", doc_classification=DocumentClassification(["hr", "legal"], "confidential", "rules", None, "t", False))[0]["metadata"]
        check("flags set per role", m["role_hr"] and m["role_legal"] and not m["role_finance"] and not m["role_all"])
        check("readable allowed_roles + numeric rank", m["allowed_roles"] == "hr,legal" and m["sensitivity_rank"] == 2)
        check("live chunk is not quarantined", m["quarantined"] is False and m["needs_review"] is False and m["policy_version"] == 2)
        m = attach_metadata(chunks, "x/doc.txt", allowed_roles="finance", sensitivity_tier="internal")[0]["metadata"]
        check("manual override still works", m["role_finance"] and m["classification_method"] == "manual" and m["classification_status"] == "manual")
        try:
            attach_metadata(chunks, "x/doc.txt", allowed_roles="wizard")
            check("invalid manual role rejected", False)
        except ValueError:
            check("invalid manual role rejected", True)

        print("\nFail-closed quarantine representation")
        dm = attach_metadata(chunks, "x/unclassified.txt")[0]["metadata"]
        check("missing classification -> explicit deny-all quarantine (no Executive, no 'all', no public)",
              dm["classification_status"] == "needs_review" and dm["quarantined"] is True and dm["needs_review"] is True
              and dm["allowed_roles"] == "" and dm["sensitivity_tier"] == "restricted" and dm["sensitivity_rank"] == 3
              and not any(dm[f"role_{r}"] for r in ORGANIZATIONAL_ROLES + ["all"]), f"{dm}")
        mb = attach_metadata(chunks, "x/bad-manual.txt", allowed_roles=["engineering", "legal"], sensitivity_tier="internal")[0]["metadata"]
        check("unapproved manual roles are quarantined", mb["quarantined"] is True and mb["allowed_roles"] == "")
        ma = attach_metadata(chunks, "x/m.txt", allowed_roles="all", sensitivity_tier="internal")[0]["metadata"]
        check("manual 'all' without approval is quarantined", ma["quarantined"] is True and ma["role_all"] is False)
        ma = attach_metadata(chunks, "x/m.txt", allowed_roles="all", sensitivity_tier="internal", org_wide_approved=True)[0]["metadata"]
        check("manual 'all' WITH approval at INTERNAL goes live", ma["role_all"] is True and ma["org_wide_approved"] is True and ma["quarantined"] is False)
        ma = attach_metadata(chunks, "x/m.txt", allowed_roles="all", sensitivity_tier="confidential", org_wide_approved=True)[0]["metadata"]
        check("manual 'all' + CONFIDENTIAL is quarantined even when 'approved'", ma["quarantined"] is True and ma["role_all"] is False)
        ma = attach_metadata(chunks, "x/m.txt", allowed_roles=["all", "finance"], sensitivity_tier="internal", org_wide_approved=True)[0]["metadata"]
        check("'all' mixed with a department is quarantined (not silently reduced)", ma["quarantined"] is True)
        invalid_doc = DocumentClassification(["engineering", "sales"], "internal", "manual", None, "test", False)
        im = attach_metadata(chunks, "x/bad-doc.txt", doc_classification=invalid_doc)[0]["metadata"]
        check("directly supplied invalid classification is revalidated", im["quarantined"] is True)
        legacy_shape = DocumentClassification(["all"], "public", "rules", None, "legacy", False)
        lm = attach_metadata(chunks, "x/legacy.txt", doc_classification=legacy_shape)[0]["metadata"]
        check("a classification carrying 'all' as a role is rejected at the boundary", lm["quarantined"] is True and lm["role_all"] is False)

        print("\nAccess filter shape")
        flt = build_access_filter(User("test", ["finance"], "restricted", True))
        flat = json.dumps(flt)
        check("filter requires not-quarantined, not-needs-review, current policy_version",
              {"quarantined": False} in flt["$and"] and {"needs_review": False} in flt["$and"] and {"policy_version": 2} in flt["$and"])
        check("filter contains ONLY the user's own role + the guarded org-wide branch (no executive expansion)",
              '"role_finance": true' in flat and '"role_executive"' not in flat and '"role_hr"' not in flat and '"role_all": true' in flat)
        exe = json.dumps(build_access_filter(User("e", ["executive"], "restricted", True)))
        check("executive filter does not expand to other departments", '"role_finance"' not in exe and '"role_legal"' not in exe)
        check("org-wide branch pins approval + INTERNAL ceiling", '"org_wide_approved": true' in flat and '{"$lte": 1}' in flat.replace('"sensitivity_rank": {"$lte": 1}', '{"$lte": 1}'))

        # ------------------------------------------------------------ end to end
        print("\nEnd to end: ingestion -> storage -> access control")
        try:
            import chromadb  # noqa: F401
        except ImportError:
            print("  SKIP  end-to-end vector-store tests (install chromadb to run them)")
        else:
            tmp = tempfile.mkdtemp()
            try:
                docs = {
                    "hr_policy.txt": HR_TEXT,
                    "payroll_summary.txt": PAYROLL_TEXT,
                    "company_faq.txt": "Internal staff notice and public announcement for all staff. " * 3,
                    "eng_spec.txt": "System architecture specification for the microservice deployment. API schema and codebase changelog. Internal draft. " * 3,
                    "legal_memo.txt": "Litigation strategy memo. Settlement position and counsel advice. Do not distribute. " * 3,
                    "vague_notes.txt": VAGUE_TEXT,
                    "unowned_notes.txt": "Quarterly notes about the new initiative and general discussion topics, second batch. " * 3,
                }
                for n, t in docs.items():
                    open(os.path.join(tmp, n), "w").write(t)
                vs = VectorStore(persist_dir=os.path.join(tmp, "vs"), collection_name="test_collection")
                emb = FakeEmbedder()
                pipe = IngestionPipeline(embedder=emb, vector_store=vs, llm_provider=PROVIDER, source_dir=tmp)

                llm.calls = 0
                for n in docs:
                    p = os.path.join(tmp, n)
                    if n == "vague_notes.txt":
                        llm.reply = js(["sales"], "internal")
                    elif n == "unowned_notes.txt":
                        llm.reply = LLMError("down")
                    if n == "company_faq.txt":
                        pipe.ingest_document(p, declared_scope="all", org_wide_approved=True)
                    else:
                        pipe.ingest_file(p)
                check("LLM called only for the two vague documents, never per chunk", llm.calls == 2, f"{llm.calls} calls")

                qpm.generate_with_retry = lambda *a, **k: "ok"
                U = lambda uid, roles, clr="restricted", active=True: User(uid, roles, clr, active)
                expected = {
                    U("finance", ["finance"]): {"payroll_summary.txt", "company_faq.txt"},
                    U("hr", ["hr"]): {"hr_policy.txt", "payroll_summary.txt", "company_faq.txt"},
                    U("legal", ["legal"]): {"legal_memo.txt", "company_faq.txt"},
                    U("eng", ["engineering"]): {"eng_spec.txt", "company_faq.txt"},
                    U("sales", ["sales"]): {"company_faq.txt"},
                    U("exec", ["executive"]): {"company_faq.txt"},                         # NO automatic departmental access
                    U("exec+fin", ["executive", "finance"]): {"payroll_summary.txt", "company_faq.txt"},
                    U("fin+legal", ["finance", "legal"]): {"payroll_summary.txt", "legal_memo.txt", "company_faq.txt"},
                    U("noroles", []): set(),
                    U("inactive", ["finance"], active=False): set(),
                }
                for hybrid in (False, True):
                    qp = QueryPipeline(embedder=emb, vector_store=vs, top_k=20, enable_query_refinement=False,
                                       enable_hybrid_retrieval=hybrid, llm_provider=PROVIDER)
                    label = "hybrid" if hybrid else "dense"
                    for user, exp in expected.items():
                        try:
                            got = {h["metadata"]["source"] for h in qp.retrieve_for_user(user, "payroll policy memo notes").hits}
                        except PermissionError:
                            got = set()
                        ok = got <= exp and (hybrid or got == exp)
                        check(f"[{label}] {user.user_id:9s} access correct" if ok else f"[{label}] {user.user_id} expected {sorted(exp)}", ok, f"got {sorted(got)}")
                    seen = {h["metadata"]["source"] for u in expected for h in (qp.retrieve_for_user(u, "notes").hits if u.is_active else [])}
                    check(f"[{label}] the quarantined document is visible to NOBODY", "unowned_notes.txt" not in seen)

                # chunk-level override inside a real ingestion (org-wide doc with one SSN chunk)
                long_public = ("Internal staff notice about the office move. " * 400 + "\n\nEmployee record: SSN 123-45-6789 held on file.\n\n"
                               + "Internal staff notice about the office move. " * 400)
                p = os.path.join(tmp, "mixed.txt")
                open(p, "w").write(long_public)
                llm.reply = js([], "internal")                                            # tier for the org-wide declaration
                out = pipe.ingest_document(p, declared_scope="all", org_wide_approved=True)
                stored = vs.get_by_doc_id(make_doc_id(p))
                ssn = [c for c in stored if "123-45-6789" in c["text"]]
                check("org-wide document with one SSN chunk: only that chunk is quarantined",
                      out.chunk_count > 1 and ssn and ssn[0]["metadata"]["quarantined"] is True
                      and any(c["metadata"]["quarantined"] is False and c["metadata"]["role_all"] for c in stored))
                check("...and the ingest outcome reports needs_review", out.needs_review)
                qp = QueryPipeline(embedder=emb, vector_store=vs, top_k=50, enable_query_refinement=False,
                                   enable_hybrid_retrieval=False, llm_provider=PROVIDER)
                for who in (U("sales", ["sales"]), U("exec", ["executive"]), U("legal", ["legal"])):
                    ids = {h["id"] for h in qp.retrieve_for_user(who, "SSN record").hits}
                    check(f"{who.user_id} cannot retrieve the quarantined SSN chunk", ssn[0]["id"] not in ids)

                q = os.path.join(tmp, "shrink.txt")
                open(q, "w").write("\n\n".join("Internal notice announcement. " * 150 for _ in range(6)))
                n1 = pipe.ingest_file(q)
                open(q, "w").write("Internal notice announcement. " * 10)
                n2 = pipe.ingest_file(q)
                left = len(vs.get_by_doc_id(make_doc_id(q)))
                check("shrunk document leaves no stale chunks", n1 > n2 and left == n2, f"{n1}->{n2}, stored {left}")
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    finally:
        clf.generate_with_retry = saved
        qpm.generate_with_retry = saved_q
        _me.MARKDOWN_DIR = saved_md
        shutil.rmtree(_md_tmp, ignore_errors=True)

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("FAILED:", *FAILED, sep="\n  - ")
    return len(FAILED)


def test_classification_policy_suite():
    assert run() == 0


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
