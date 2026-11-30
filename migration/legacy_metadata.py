"""
Policy v1 -> v2 migration of the persistent ChromaDB collection (and its authoritative DB records).

Why it exists
-------------
Vectors written under the old policy carry metadata that must not be trusted: `role_all` was assigned
automatically (public-looking titles, rules fallbacks, LLM answers), `executive` was a silent fallback,
and employees held `all`. Nothing here assumes old metadata is safe.

What it does (copy-on-write; the original collection is never modified)
-----------------------------------------------------------------------
 1. PLAN      read every legacy chunk; group by doc_id; decide per document:
                retained     no `all`, not flagged, internally valid -> same roles/tier, v2 contract
                reclassified had `all`; the corrected rules engine finds exactly ONE clear department owner and
                             every chunk was `all` -> that department (narrower than before), tier never lowered
                quarantined  everything else: had `all` without a clear owner, mixed all/non-all chunks,
                             legacy needs_review / failsafe, invalid roles, unapproved combinations,
                             inconsistent tier/rank, or a planning error -> deny-all, reviewer proposal kept
              Rules only (no LLM): reproducible, offline, and "LLM unavailable" is already quarantine.
 2. STAGE     copy text + stored embeddings + NEW metadata into `<collection>__v2_staging`.
              No re-embedding, so source text and doc IDs are preserved exactly.
 3. DATABASE  create documents / policies / review rows / audit rows in an UNCOMMITTED transaction.
 4. VALIDATE  ids, text, embeddings identical; every chunk parses as a valid v2 policy; NO CHUNK IS WIDER
              than before (departments allowed ⊆ old, tier rank >= old); no unapproved `all`; DB and
              Chroma agree (services.document_policy.verify_document).
 5. COMMIT    DB commit, then swap: live -> `<collection>__legacy_backup_<ts>`, staging -> live.
              A journal records each step so `recover()` can finish or undo an interrupted run.
 6. KEEP      the backup stays until `finalize()` is called explicitly after validation.

BM25: there is no persisted BM25 index to rebuild — it is built per request from the already
access-filtered candidate set — so metadata changes take effect on the next query (report says so).
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import logging
import os
import re
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from config import (ALL_ROLES_PSEUDO_ROLE, DEFAULT_SENSITIVITY_TIER, MARKDOWN_DIR, ORGANIZATIONAL_ROLES,
                    POLICY_VERSION, STATE_DIR, STATUS_RECLASSIFIED, TIER_RANK, VECTOR_STORE_COLLECTION,
                    VECTOR_STORE_DIR, role_flag)
from ingestion.classify import _policy_problems, _rule_classify, validate_chunk, DocumentClassification
from ingestion.metadata import access_metadata
from ingestion.vector_store import VectorStore
from policy.access import parse_chunk_policy

logger = logging.getLogger("migration")

# The principals the old query/auth.py shipped. Reported (as retired) so the migration report shows
# every employee principal that carried the 'all' pseudo-role.
LEGACY_DEMO_PRINCIPALS = {
    "demo-token-finance": ["finance", "all"], "demo-token-hr": ["hr", "all"], "demo-token-legal": ["legal", "all"],
    "demo-token-engineer": ["engineering", "all"], "demo-token-sales": ["sales", "all"],
    "demo-token-exec": ["executive", "finance", "hr", "legal", "engineering", "sales", "all"],
}
_CHUNK_RE = re.compile(r"::chunk-(\d+)$")


class MigrationError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
@dataclass
class DocDecision:
    doc_id: str
    source: str
    outcome: str                      # retained | reclassified | quarantined
    reasons: List[str]
    chunks: int
    legacy_roles: List[str]
    legacy_tiers: List[str]
    new_roles: List[str]
    new_tier: str
    had_org_wide: bool = False
    failed: bool = False
    error: str = ""


@dataclass
class MigrationReport:
    migration_id: str
    started_at: str
    mode: str                                         # dry-run | applied | failed | rolled_back
    collection: str
    documents_total: int = 0
    chunks_total: int = 0
    documents_migrated: int = 0                       # = retained + reclassified + quarantined (all converted to v2)
    documents_retained: int = 0
    documents_reclassified: int = 0
    documents_quarantined: int = 0
    documents_requiring_manual_review: int = 0        # review records opened
    documents_failed: int = 0                         # planning error -> quarantined as the safe fallback
    documents_already_v2: int = 0                     # written by the new code before the migration ran; copied untouched
    legacy_org_wide_documents: int = 0
    legacy_org_wide_chunks: int = 0
    legacy_principals_with_all: List[str] = field(default_factory=list)
    bm25: str = ("No persisted BM25 index exists: it is built per request from the access-filtered candidates, "
                 "so migrated metadata applies immediately.")
    validation: Dict = field(default_factory=dict)
    backup_collection: Optional[str] = None
    errors: List[str] = field(default_factory=list)
    documents: List[DocDecision] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)

    def summary(self) -> str:
        return (f"[{self.mode}] documents={self.documents_total} chunks={self.chunks_total} | migrated={self.documents_migrated} "
                f"retained={self.documents_retained} reclassified={self.documents_reclassified} quarantined={self.documents_quarantined} "
                f"manual_review={self.documents_requiring_manual_review} failed={self.documents_failed} | "
                f"legacy org-wide docs={self.legacy_org_wide_documents} ({self.legacy_org_wide_chunks} chunks)")


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------
def _legacy_roles(meta: Dict) -> Tuple[List[str], bool]:
    depts = [r for r in ORGANIZATIONAL_ROLES if meta.get(role_flag(r)) is True]
    return depts, meta.get(role_flag(ALL_ROLES_PSEUDO_ROLE)) is True


def _chunk_index(chunk_id: str) -> int:
    m = _CHUNK_RE.search(chunk_id)
    return int(m.group(1)) if m else 0


def _document_text(doc_id: str, rows: List[Dict], md_dir: str) -> str:
    """Prefer the saved extracted markdown (full, un-overlapped text); else rebuild from chunks."""
    for path in sorted(glob.glob(os.path.join(md_dir, f"{doc_id}_*.md"))):
        try:
            with open(path, encoding="utf-8") as f:
                t = f.read()
            if t.strip():
                return t
        except OSError:
            continue
    return "\n\n".join(r["text"] for r in sorted(rows, key=lambda r: _chunk_index(r["id"])))


def _identity(m: Dict) -> Dict:
    return {k: m.get(k) for k in ("doc_id", "source", "page", "section", "ingested_at")}


def _provenance(m: Dict, outcome: str, migration_id: str) -> Dict:
    return {"migrated_at": datetime.now(timezone.utc).isoformat(), "migration_id": migration_id,
            "migration_outcome": outcome, "legacy_allowed_roles": str(m.get("allowed_roles") or ""),
            "legacy_tier": str(m.get("sensitivity_tier") or "")}


def _quarantine_meta(m: Dict, outcome: str, migration_id: str, reason: str, proposed_roles, proposed_all, proposed_tier) -> Dict:
    return {**_identity(m), "classification_method": "legacy_migration", "chunk_override": False,
            **access_metadata([], DEFAULT_SENSITIVITY_TIER, quarantined=True, proposed_roles=proposed_roles,
                              proposed_scope_all=proposed_all, proposed_tier=proposed_tier, quarantine_reason=reason),
            **_provenance(m, outcome, migration_id)}


def plan_document(doc_id: str, rows: List[Dict], md_dir: str, migration_id: str) -> Tuple[DocDecision, List[Dict]]:
    """Decide one document. Returns (decision, new metadata per row in the same order as `rows`)."""
    source = str(rows[0]["metadata"].get("source") or doc_id)
    states = []
    for r in rows:
        m = r["metadata"]
        depts, had_all = _legacy_roles(m)
        tier = m.get("sensitivity_tier")
        states.append({"depts": depts, "all": had_all, "tier": tier, "needs_review": m.get("needs_review") is True,
                       "method": m.get("classification_method"), "rank_ok": tier in TIER_RANK and m.get("sensitivity_rank") == TIER_RANK.get(tier)})
    legacy_roles = sorted({r for s in states for r in s["depts"]})
    legacy_tiers = sorted({str(s["tier"]) for s in states}, key=lambda t: TIER_RANK.get(t, 99))
    any_all = any(s["all"] for s in states)
    all_all = all(s["all"] for s in states)
    max_old_tier = max((s["tier"] for s in states if s["tier"] in TIER_RANK), key=lambda t: TIER_RANK[t], default=None)

    def quarantine(reasons: List[str], proposed_roles=(), proposed_all=False, proposed_tier=None):
        reason = "; ".join(reasons)
        metas = [_quarantine_meta(r["metadata"], "quarantined", migration_id, reason, list(proposed_roles), proposed_all, proposed_tier or max_old_tier)
                 for r in rows]
        return DocDecision(doc_id, source, "quarantined", reasons, len(rows), legacy_roles, legacy_tiers, [], DEFAULT_SENSITIVITY_TIER, any_all), metas

    # ---- anything the legacy system itself distrusted, or that is structurally inconsistent
    flagged = [s for s in states if s["needs_review"] or s["method"] == "failsafe"]
    if flagged:
        return quarantine(["legacy classification was flagged for review / came from the failsafe path"], legacy_roles, any_all)
    if any(not s["rank_ok"] for s in states):
        return quarantine(["legacy tier/rank missing or inconsistent"], legacy_roles, any_all)

    if any_all:
        if not all_all:
            return quarantine(["document mixes org-wide and department-scoped chunks (a prior silent "
                               "all->executive conversion cannot be trusted)"], legacy_roles, True)
        text = _document_text(doc_id, rows, md_dir)
        rule = _rule_classify(text, source)
        if rule.status != "clear":
            problems = ["no clear department owner under the corrected rules"]
        elif len(rule.roles) != 1:
            # A document that had NO department owner and now matches several is cross-departmental:
            # a reviewer must approve that, it is not decided mechanically.
            problems = [f"rules match several departments {rule.roles}; cross-departmental access needs reviewer approval"]
        else:
            problems = _policy_problems(rule.roles, rule.tier or "")
        if not problems:
            tier = rule.tier if TIER_RANK[rule.tier] >= TIER_RANK[max_old_tier] else max_old_tier
            doc_cls = DocumentClassification(rule.roles, tier, "legacy_migration", None,
                                             f"legacy org-wide document reclassified by corrected rules: roles={rule.roles}, tier={tier}", False, rule.status)
            metas = []
            for r in rows:
                cc = validate_chunk(r["text"], doc_cls)
                old_tier = r["metadata"]["sensitivity_tier"]
                chunk_tier = cc.tier if TIER_RANK[cc.tier] >= TIER_RANK[old_tier] else old_tier
                if cc.quarantined:
                    metas.append(_quarantine_meta(r["metadata"], "reclassified", migration_id, "; ".join(cc.reasons), rule.roles, False, chunk_tier))
                else:
                    metas.append({**_identity(r["metadata"]), "classification_method": "legacy_migration", "chunk_override": cc.overridden,
                                  **access_metadata(cc.roles, chunk_tier, status=STATUS_RECLASSIFIED),
                                  **_provenance(r["metadata"], "reclassified", migration_id)})
            return (DocDecision(doc_id, source, "reclassified", [f"was org-wide; corrected rules found owner {rule.roles}"], len(rows),
                                legacy_roles, legacy_tiers, list(rule.roles), tier, True), metas)
        return quarantine(["was org-wide by automatic classification: " + "; ".join(problems)], rule.roles, True, rule.tier)

    # ---- no `all`: retain only if every chunk is valid under the corrected policy
    metas, reasons = [], []
    for s in states:
        probs = _policy_problems(s["depts"], s["tier"]) if s["depts"] else ["chunk has no department role"]
        reasons += probs
    if reasons:
        return quarantine(sorted(set(reasons)), legacy_roles, False)
    for r, s in zip(rows, states):
        m = r["metadata"]
        metas.append({**_identity(m), "classification_method": m.get("classification_method") or "rules",
                      "chunk_override": m.get("chunk_override") is True,
                      **access_metadata(s["depts"], s["tier"], status="classified"), **_provenance(m, "retained", migration_id)})
    new_roles = sorted({r for s in states for r in s["depts"]})
    new_tier = min((s["tier"] for s in states), key=lambda t: TIER_RANK[t])
    return DocDecision(doc_id, source, "retained", [], len(rows), legacy_roles, legacy_tiers, new_roles, new_tier), metas


def _group_by_doc(rows: List[Dict]) -> Dict[str, List[Dict]]:
    g: Dict[str, List[Dict]] = {}
    for r in rows:
        g.setdefault(str(r["metadata"].get("doc_id") or r["id"].split("::")[0]), []).append(r)
    return g


@dataclass
class Plan:
    report: MigrationReport
    new_rows: List[Dict]                              # id, text, embedding, metadata (v2)
    decisions: List[DocDecision]
    rows_by_doc: Dict[str, List[Dict]]


def build_plan(legacy: VectorStore, md_dir: str, migration_id: str, mode: str) -> Plan:
    rows = legacy.get_all(include_embeddings=True)
    report = MigrationReport(migration_id=migration_id, started_at=datetime.now(timezone.utc).isoformat(), mode=mode,
                             collection=legacy.collection_name, chunks_total=len(rows))
    groups = _group_by_doc(rows)
    report.documents_total = len(groups)
    new_rows, decisions = [], []
    for doc_id, drows in sorted(groups.items()):
        try:
            if all(r["metadata"].get("policy_version") == POLICY_VERSION for r in drows):
                # Written by the new code before this migration ran: copy across untouched.
                live = [parse_chunk_policy(r["metadata"]) for r in drows]
                roles = sorted({x for p in live if p and not p.quarantined for x in p.roles})
                tier = min((p.tier for p in live if p and not p.quarantined), key=lambda t: TIER_RANK[t], default=DEFAULT_SENSITIVITY_TIER)
                d = DocDecision(doc_id, str(drows[0]["metadata"].get("source") or doc_id), "already_v2", ["already policy v2"],
                                len(drows), [], [], roles, tier)
                metas = [dict(r["metadata"]) for r in drows]
            else:
                d, metas = plan_document(doc_id, drows, md_dir, migration_id)
        except Exception as e:  # noqa: BLE001  planning bug on one document must not widen or lose it
            logger.exception("planning failed for %s", doc_id)
            src = str(drows[0]["metadata"].get("source") or doc_id)
            reason = f"migration error: {type(e).__name__}"
            metas = [_quarantine_meta(r["metadata"], "quarantined", migration_id, reason, [], False, None) for r in drows]
            d = DocDecision(doc_id, src, "quarantined", [reason], len(drows), [], [], [], DEFAULT_SENSITIVITY_TIER, failed=True, error=str(e)[:300])
        decisions.append(d)
        for r, m in zip(drows, metas):
            new_rows.append({"id": r["id"], "text": r["text"], "embedding": r["embedding"], "metadata": m})
    c = Counter(d.outcome for d in decisions)
    report.documents_retained, report.documents_reclassified, report.documents_quarantined = c["retained"], c["reclassified"], c["quarantined"]
    report.documents_already_v2 = c["already_v2"]
    report.documents_migrated = report.documents_retained + report.documents_reclassified + report.documents_quarantined
    report.documents_failed = sum(d.failed for d in decisions)
    report.documents_requiring_manual_review = report.documents_quarantined
    report.legacy_org_wide_documents = sum(d.had_org_wide for d in decisions)
    report.legacy_org_wide_chunks = sum(1 for r in rows if r["metadata"].get("policy_version") != POLICY_VERSION and _legacy_roles(r["metadata"])[1])
    report.legacy_principals_with_all = sorted(f"{k} (retired demo principal: {v})" for k, v in LEGACY_DEMO_PRINCIPALS.items() if ALL_ROLES_PSEUDO_ROLE in v)
    report.documents = decisions
    return Plan(report, new_rows, decisions, groups)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
def _sha(t: str) -> str:
    return hashlib.sha256(t.encode("utf-8")).hexdigest()


def validate_staging(legacy: VectorStore, staging: VectorStore, plan: Plan) -> Dict:
    """Everything that must hold before the swap. Returns {check: bool|detail}; migration aborts unless all pass."""
    old = {r["id"]: r for r in legacy.get_all(include_embeddings=True)}
    new = {r["id"]: r for r in staging.get_all(include_embeddings=True)}
    res: Dict = {}
    res["chunk_count_matches"] = len(old) == len(new)
    res["ids_identical"] = set(old) == set(new)
    res["text_preserved"] = all(_sha(old[i]["text"]) == _sha(new[i]["text"]) for i in old if i in new)
    res["embeddings_preserved"] = all(old[i]["embedding"] is not None and new[i]["embedding"] is not None
                                      and len(old[i]["embedding"]) == len(new[i]["embedding"])
                                      and max((abs(a - b) for a, b in zip(old[i]["embedding"], new[i]["embedding"])), default=0) < 1e-6
                                      for i in old if i in new)
    res["doc_ids_preserved"] = all(old[i]["metadata"].get("doc_id") == new[i]["metadata"].get("doc_id") for i in old if i in new)
    bad_policy, widened, bad_all = [], [], []
    for i, n in new.items():
        cp = parse_chunk_policy(n["metadata"])
        if cp is None:
            bad_policy.append(i)
            continue
        o_depts, o_all = _legacy_roles(old[i]["metadata"]) if i in old else ([], False)
        o_rank = TIER_RANK.get(old[i]["metadata"].get("sensitivity_tier"), 3) if i in old else 3
        allowed_before = set(ORGANIZATIONAL_ROLES) if o_all else set(o_depts)
        if cp.quarantined:
            continue                                   # deny-all can never be wider
        if not (cp.roles <= allowed_before) or cp.rank < o_rank or (cp.scope_all and not o_all):
            widened.append(i)
        if cp.scope_all and not cp.org_wide_approved:
            bad_all.append(i)
    res["every_chunk_valid_v2_policy"] = not bad_policy
    res["no_chunk_wider_than_before"] = not widened
    res["no_unapproved_org_wide"] = not bad_all
    res["legacy_org_wide_not_carried_over"] = not any(n["metadata"].get("role_all") is True for n in new.values())
    res["details"] = {"invalid": bad_policy[:10], "widened": widened[:10], "unapproved_all": bad_all[:10]}
    return res


def _validation_ok(v: Dict) -> bool:
    return all(val for k, val in v.items() if k != "details")


# ---------------------------------------------------------------------------
# Database records
# ---------------------------------------------------------------------------
def write_database(session, plan: Plan, actor_id=None) -> None:
    from app import audit
    from app.models import Document
    from app.services.document_policy import apply_classification
    existing = {d.vector_doc_id for d in session.query(Document.vector_doc_id).all()}
    for d in plan.decisions:
        if d.doc_id in existing:
            continue
        ext = os.path.splitext(d.source)[1].lstrip(".").lower()[:8] or "bin"
        metas = plan_rows_for(plan, d.doc_id)
        quarantined = d.outcome == "quarantined" or (d.outcome == "already_v2" and all(m["metadata"]["quarantined"] for m in metas))
        doc = Document(vector_doc_id=d.doc_id, display_name=d.source[:255], file_type=ext, origin="legacy_import",
                       status="NEEDS_REVIEW" if quarantined else "COMPLETED", chunk_count=d.chunks,
                       quarantined_chunk_count=d.chunks if quarantined else 0,
                       status_detail=f"legacy import ({d.outcome})")
        session.add(doc)
        session.flush()
        if quarantined:
            m0 = metas[0]["metadata"]
            cls = DocumentClassification([], DEFAULT_SENSITIVITY_TIER, "legacy_migration", None, "quarantined: " + "; ".join(d.reasons), True,
                                         proposed_roles=[r for r in m0["proposed_roles"].split(",") if r],
                                         proposed_scope_all=m0["proposed_scope_all"], proposed_tier=m0["proposed_tier"] or None)
        else:
            # document policy = the loosest chunk (union of roles, lowest tier) so no chunk can exceed it
            live = [m["metadata"] for m in metas if not m["metadata"]["quarantined"]]
            roles = sorted({r for m in live for r in ORGANIZATIONAL_ROLES if m[role_flag(r)]})
            tier = min((m["sensitivity_tier"] for m in live), key=lambda t: TIER_RANK[t])
            scope_all = any(m["role_all"] for m in live)
            if scope_all:                                    # only reachable for already_v2 approved org-wide documents
                roles = []
            method = live[0]["classification_method"]
            cls = DocumentClassification(roles, tier, "legacy_migration" if d.outcome == "reclassified" else (method if method in ("rules", "llm", "manual") else "rules"),
                                         None, "; ".join(d.reasons) or "retained from legacy classification", False,
                                         scope_all=scope_all, org_wide_approved=scope_all)
        apply_classification(session, doc, cls, actor_id=actor_id, open_review=True)
        audit.record(session, f"migration.document_{d.outcome}", actor_id=actor_id, target_type="document", target_id=str(doc.id),
                     details={"migration_id": plan.report.migration_id, "vector_doc_id": d.doc_id, "source": d.source,
                              "reasons": d.reasons, "legacy_roles": d.legacy_roles, "legacy_tiers": d.legacy_tiers,
                              "new_roles": d.new_roles, "new_tier": d.new_tier, "had_org_wide": d.had_org_wide})
    session.flush()


def plan_rows_for(plan: Plan, doc_id: str) -> List[Dict]:
    ids = {r["id"] for r in plan.rows_by_doc[doc_id]}
    return [r for r in plan.new_rows if r["id"] in ids]


def verify_database_agrees(session, vector_store: VectorStore) -> List[str]:
    """Chroma vs the authoritative DB, document by document. Empty list == they agree."""
    from app.models import Document
    from app.services.document_policy import verify_document
    problems = []
    seen = set()
    for doc in session.query(Document).all():
        seen.add(doc.vector_doc_id)
        chunks = vector_store.get_by_doc_id(doc.vector_doc_id)
        for p in verify_document(doc.policy, [c["metadata"] for c in chunks]):
            problems.append(f"{doc.vector_doc_id} ({doc.display_name}): {p}")
    orphans = {str(r["metadata"].get("doc_id")) for r in vector_store.get_all()} - seen
    problems += [f"{o}: present in the vector store but not in the database" for o in sorted(orphans)]
    return problems


# ---------------------------------------------------------------------------
# Execution, journal, recovery
# ---------------------------------------------------------------------------
class Journal:
    def __init__(self, path: str):
        self.path = path

    def write(self, **state):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        cur = self.read() or {}
        cur.update(state, updated_at=datetime.now(timezone.utc).isoformat())
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cur, f, indent=2)
        os.replace(tmp, self.path)

    def read(self) -> Optional[Dict]:
        try:
            with open(self.path, encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return None


def _names(client) -> List[str]:
    return [c.name if hasattr(c, "name") else str(c) for c in client.list_collections()]


def run_migration(*, vector_dir: str = VECTOR_STORE_DIR, collection: str = VECTOR_STORE_COLLECTION, session_factory=None,
                  md_dir: str = MARKDOWN_DIR, apply: bool = False, report_path: Optional[str] = None,
                  journal_path: Optional[str] = None, fault: Optional[Callable[[str], None]] = None) -> MigrationReport:
    """`fault(point)` is a test hook that may raise to simulate a crash at a named point."""
    fault = fault or (lambda _p: None)
    migration_id = uuid.uuid4().hex[:12]
    journal = Journal(journal_path or os.path.join(STATE_DIR, "migration_journal.json"))
    report_path = report_path or os.path.join(STATE_DIR, "migration_report.json")
    legacy = VectorStore(persist_dir=vector_dir, collection_name=collection)
    plan = build_plan(legacy, md_dir, migration_id, "applied" if apply else "dry-run")

    def save(report):
        os.makedirs(os.path.dirname(report_path), exist_ok=True)
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report.to_json())

    if not apply:
        save(plan.report)
        return plan.report
    if session_factory is None:
        raise MigrationError("a database session factory is required to apply the migration")

    staging_name = f"{collection}__v2_staging"
    client = legacy.client
    if staging_name in _names(client):
        client.delete_collection(staging_name)         # leftover of an interrupted run; the live collection is untouched
    journal.write(migration_id=migration_id, state="started", collection=collection, staging=staging_name, backup=None)
    session = session_factory()
    try:
        staging = VectorStore(persist_dir=vector_dir, collection_name=staging_name)
        B = 200
        for i in range(0, len(plan.new_rows), B):
            batch = plan.new_rows[i:i + B]
            staging.upsert(ids=[r["id"] for r in batch], embeddings=[r["embedding"] for r in batch],
                           documents=[r["text"] for r in batch], metadatas=[r["metadata"] for r in batch])
            fault("during_staging")
        journal.write(state="staged")
        write_database(session, plan)
        fault("after_database_write")
        validation = validate_staging(legacy, staging, plan)
        disagreements = verify_database_agrees(session, staging)
        validation["database_agrees_with_vector_store"] = not disagreements
        validation["details"]["database_disagreements"] = disagreements[:20]
        plan.report.validation = validation
        if not _validation_ok(validation):
            raise MigrationError(f"validation failed: {validation['details']} / {[k for k, v in validation.items() if v is False]}")
        journal.write(state="validated")
        fault("after_validation")
        session.commit()
        journal.write(state="db_committed")
        fault("after_db_commit")
        _swap(client, collection, staging_name, journal, fault)
        plan.report.backup_collection = journal.read()["backup"]
        journal.write(state="completed", backup=plan.report.backup_collection)
    except BaseException as e:
        session.rollback()
        try:
            st = (journal.read() or {}).get("state")
            if st in ("started", "staged", "validated"):
                if staging_name in _names(client):
                    client.delete_collection(staging_name)
                journal.write(state="rolled_back", error=f"{type(e).__name__}: {e}"[:500])
        except Exception:  # noqa: BLE001
            logger.exception("cleanup after a failed migration also failed; run recover()")
        plan.report.mode = "failed"
        plan.report.errors.append(f"{type(e).__name__}: {e}"[:500])
        save(plan.report)
        raise
    finally:
        session.close()
    save(plan.report)
    return plan.report


def _swap(client, collection: str, staging_name: str, journal: Journal, fault) -> None:
    backup = f"{collection}__legacy_backup_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    journal.write(backup=backup, state="swapping")
    client.get_collection(collection).modify(name=backup)
    fault("after_backup_rename")
    try:
        client.get_collection(staging_name).modify(name=collection)
    except Exception:
        client.get_collection(backup).modify(name=collection)      # put the original back
        raise


def recover(*, vector_dir: str = VECTOR_STORE_DIR, collection: str = VECTOR_STORE_COLLECTION,
            journal_path: Optional[str] = None) -> str:
    """Bring an interrupted migration to a consistent end state. Returns what it did."""
    journal = Journal(journal_path or os.path.join(STATE_DIR, "migration_journal.json"))
    st = journal.read()
    if not st:
        return "no journal; nothing to recover"
    client = VectorStore(persist_dir=vector_dir, collection_name=collection).client
    names, staging, backup = _names(client), st.get("staging"), st.get("backup")
    state = st.get("state")
    if state in ("completed", "rolled_back"):
        return f"already {state}"
    if state in ("started", "staged", "validated"):
        if staging in names:
            client.delete_collection(staging)
        journal.write(state="rolled_back")
        return "rolled back: staging discarded, original collection untouched (DB transaction was never committed)"
    # db_committed / swapping: the database already describes v2, so finish the swap.
    if staging not in names:
        raise MigrationError("cannot recover: the staged v2 collection is missing; restore from the backup manually")
    if backup and backup in names:
        # The legacy collection was already renamed away. Anything now called `collection` was auto-created
        # (e.g. the app started inside the window and VectorStore get-or-created it): it must be EMPTY.
        if collection in names:
            live = client.get_collection(collection)
            if live.count() != 0:
                raise MigrationError(f"refusing to replace a non-empty '{collection}' during recovery")
            client.delete_collection(collection)
    elif collection in names:
        backup = backup or f"{collection}__legacy_backup_recovered"
        client.get_collection(collection).modify(name=backup)
    client.get_collection(staging).modify(name=collection)
    journal.write(state="completed", backup=backup)
    return "completed the interrupted swap"


def rollback(*, vector_dir: str = VECTOR_STORE_DIR, collection: str = VECTOR_STORE_COLLECTION, session_factory=None,
             journal_path: Optional[str] = None) -> str:
    """Undo a COMPLETED migration: restore the legacy collection and remove the import's DB records."""
    journal = Journal(journal_path or os.path.join(STATE_DIR, "migration_journal.json"))
    st = journal.read()
    if not st or st.get("state") != "completed" or not st.get("backup"):
        raise MigrationError("no completed migration with a retained backup to roll back")
    client = VectorStore(persist_dir=vector_dir, collection_name=collection).client
    if st["backup"] not in _names(client):
        raise MigrationError("backup collection no longer exists (already finalized?)")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    client.get_collection(collection).modify(name=f"{collection}__v2_rolled_back_{stamp}")
    client.get_collection(st["backup"]).modify(name=collection)
    if session_factory is not None:
        from app import audit
        from app.models import Document
        s = session_factory()
        try:
            n = s.query(Document).filter(Document.origin == "legacy_import").delete(synchronize_session=False)
            audit.record(s, "migration.rolled_back", details={"migration_id": st.get("migration_id"), "documents_removed": n})
            s.commit()
        finally:
            s.close()
    journal.write(state="rolled_back_after_completion")
    return "restored the legacy collection; imported database records removed"


def finalize(*, vector_dir: str = VECTOR_STORE_DIR, collection: str = VECTOR_STORE_COLLECTION, journal_path: Optional[str] = None) -> str:
    """Delete the legacy backup. Only after a completed, validated migration; irreversible."""
    journal = Journal(journal_path or os.path.join(STATE_DIR, "migration_journal.json"))
    st = journal.read()
    if not st or st.get("state") != "completed":
        raise MigrationError("refusing to delete the backup: no completed migration")
    client = VectorStore(persist_dir=vector_dir, collection_name=collection).client
    if st["backup"] in _names(client):
        client.delete_collection(st["backup"])
    journal.write(state="finalized", backup=None)
    return "legacy backup deleted"


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Migrate legacy (policy v1) vector metadata to policy v2")
    ap.add_argument("--apply", action="store_true", help="perform the migration (default: dry-run report only)")
    ap.add_argument("--recover", action="store_true"); ap.add_argument("--rollback", action="store_true")
    ap.add_argument("--finalize", action="store_true", help="delete the legacy backup (irreversible)")
    ap.add_argument("--vector-dir", default=VECTOR_STORE_DIR); ap.add_argument("--report")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    sf = None
    if a.apply or a.rollback:
        from app.db import make_engine, make_session_factory
        from app.settings import load_settings
        sf = make_session_factory(make_engine(load_settings().database_url))
    if a.recover:
        print(recover(vector_dir=a.vector_dir)); return 0
    if a.rollback:
        print(rollback(vector_dir=a.vector_dir, session_factory=sf)); return 0
    if a.finalize:
        print(finalize(vector_dir=a.vector_dir)); return 0
    rep = run_migration(vector_dir=a.vector_dir, session_factory=sf, apply=a.apply, report_path=a.report)
    print(rep.summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
