# RB-RAG — Secure Knowledge. Authorized Intelligence.

Role-based RAG with an enterprise FastAPI backend. The original ingestion/retrieval pipeline is unchanged in
shape; the access-control model around it was corrected and the pipeline is now served by a real,
database-backed API. **Read "Access policy (v2)" before changing anything that touches roles.**

## Access policy (v2)

```
ACCESS = EXPLICIT_ROLE_MATCH AND CLEARANCE_ALLOWED AND NOT_QUARANTINED
EXPLICIT_ROLE_MATCH = USER_ROLE_MATCH OR (DOCUMENT_SCOPE == "all" AND DOCUMENT_IS_APPROVED_ORG_WIDE)
```

* Six employee roles — `finance hr legal engineering sales executive` — assigned **explicitly**, one or many.
  `all` is **never** an employee role (rejected by the principal, the API schema, and a foreign key).
* Executive has no automatic departmental access; HR's administrative power gives no document access.
* Clearance (`public<internal<confidential<restricted`) is stored separately and defaults to INTERNAL. HR
  can assign up to CONFIDENTIAL; RESTRICTED requires `clearance:assign_restricted`. Changes are audited.
* `all` is a *document* scope: explicit declaration + approver, PUBLIC/INTERNAL only. PUBLIC ≠ org-wide.
* Unknown owner → quarantine (deny-all). Unknown sensitivity → RESTRICTED. No fallback widens access.
* Enforced at four layers: Chroma filter → authorization re-check before reranking → re-check before LLM
  context → database `CHECK`/FK constraints. The single rule lives in `policy/access.py`.

## Enterprise backend

```
app/            FastAPI: routers/, services/, models.py (SQLAlchemy 2), security.py, permissions.py, cli.py
alembic/        schema migrations (PostgreSQL)       policy/   the access rule (pure, no I/O)
migration/      legacy v1 -> v2 vector-metadata migration
query/ ingestion/  the existing RAG pipeline          tests/    pytest (see below)
```

**Run it**
```bash
pip install -r requirements.txt
cp .env.example .env            # set DATABASE_URL, JWT_SECRET (>= 32 chars), COOKIE_SECURE
alembic upgrade head            # creates tables and seeds exactly the six roles
python -m app.cli create-user --email you@corp.com --name "You" --roles hr --clearance internal
python -m app.cli grant-permission --email you@corp.com --permission documents:review   # administrative powers are CLI-only
uvicorn api:app --port 8000     # (or: uvicorn app.main:app_factory --factory)
```

| Area | Endpoints |
|---|---|
| Auth | `POST /api/auth/login · refresh · logout · change-password`, `GET /api/auth/me` |
| Users (`users:manage`) | `GET/POST /api/users`, `GET/PATCH/DELETE /api/users/{id}`, `POST /api/users/{id}/reactivate` |
| Documents | `POST /api/documents/upload` (202), `GET /api/documents`, `GET /api/documents/{id}`, `…/status`, `DELETE` (uploader or HR/reviewer), `PUT …/policy` (reviewer) |
| Review (`documents:review`) | `GET /api/reviews`, `POST /api/reviews/{id}/resolve` |
| Chat | `POST /api/chat`, `GET/DELETE /api/conversations`, `GET/DELETE /api/conversations/{id}` |

**Auth model.** Argon2id passwords; 15-minute access JWT (HS256, algorithm pinned, **no roles/clearance in
it** — loaded from the DB every request, so changes apply on the next call); opaque 7-day refresh token,
SHA-256-hashed at rest, in an HttpOnly `SameSite=Strict` cookie scoped to `/api/auth`, rotated on use, and
**reuse of a rotated token revokes the whole login**; lockout after repeated failures with identical error
messages; password change revokes every session; `X-Requested-With: rbrag` required on the two cookie endpoints.

**Separation of duties.** Permissions: `users:manage`, `clearance:assign`, and `documents:delete` (HR by default),
`clearance:assign_restricted`, `documents:review`, `documents:approve_org_wide`. The remaining permissions are
explicit and **grantable only through the CLI**. Employees may delete their own uploads; HR may delete any document.
Nobody can change their own roles or clearance. New accounts get a temporary password usable only for changing it.
Admin-initiated password reset is deliberately absent.

**Uploads.** Extension allow-list (pdf/docx/txt/csv), size enforced while streaming, content sniffed against
the claimed type, server-generated `0600` file name, original name sanitised. Processing runs in a background
task through the *existing* `IngestionPipeline` (statuses UPLOADED → EXTRACTING → CHUNKING → CLASSIFYING →
EMBEDDING → INDEXING → NEEDS_REVIEW/COMPLETED/FAILED). A document is deny-all until classification is accepted.
The uploader's roles are stored on the review record as a *hint* and grant nothing.

## Migrating legacy data (policy v1 → v2)

Metadata written under v1 is untrusted: `role_all` was assigned automatically, `executive` was a failsafe, demo
principals carried `all`. Legacy chunks (no `policy_version`) match **no** query until migrated.

```bash
python -m migration.legacy_metadata                       # DRY RUN: writes data/state/migration_report.json, changes nothing
python -m migration.legacy_metadata --apply               # stage -> DB rows -> validate -> commit -> swap (needs DATABASE_URL)
python -m migration.legacy_metadata --recover             # finish/undo an interrupted run (journal-driven)
python -m migration.legacy_metadata --rollback            # restore the legacy collection, remove imported DB rows
python -m migration.legacy_metadata --finalize            # delete the legacy backup (irreversible; only after validation)
```
Copy-on-write: a staging collection reuses stored text + embeddings (no re-embedding; doc IDs preserved),
validated for identical ids/text/embeddings, valid v2 policy on every chunk, **no chunk wider than before**,
no unapproved `all`, and DB↔Chroma agreement, before the swap. The original is kept as
`rag_documents__legacy_backup_<ts>` until `--finalize`. There is no persisted BM25 index to rebuild (it is built
per request from the filtered candidates). `docs/migration_report_dry_run.json` is the dry run on the supplied data.

## Tests
```bash
pip install -r requirements-dev.txt
pytest                       # 146 tests (policy, classification, migration, auth, users, documents, chat, PostgreSQL)
python -m tests.test_classification   # the original script-style suite, now asserting policy v2
```
Embeddings and LLMs are deterministic fakes (no network). `tests/test_postgres.py` runs Alembic, the DB
constraints and an end-to-end flow on an embedded real PostgreSQL (skipped if `pgserver` is absent).

## Known limitations / decisions to review
* **Stored answers.** A conversation keeps the answers the user was cleared for *at the time*. On read, citations
  the user can no longer access are redacted and old answers are never fed back into prompts, but the answer
  text itself cannot be un-derived. Delete conversations when revoking sensitive access if that matters.
* **Account bootstrap.** Whoever can create users and assign roles (`users:manage`) can mint an account with any
  role. Mitigations: temporary-password-only first login, no self-modification, audit of every grant. A real
  invite/SSO flow and two-person approval of role grants are the proper fix.
* **Retrieval cost.** BM25 is built per request over all authorized chunks (loads embeddings). Fine at this scale;
  needs a per-scope cache (keyed by the *full* filter) at larger scale.
* **Rules-based migration reclassification** only handles single-owner results; everything else is quarantined.
  Expect to review the quarantine queue after migrating.
* `data/extracted_markdown/` holds a plaintext copy of every document and is not access-controlled at the filesystem level.

---

# RAG Ingestion + Query Pipeline (details)

## Layout

```
rag_pipeline/
├── config.py                 # all tunables: paths, chunk size/overlap, model names, log settings
├── logging_setup.py           # app.log (rotating) + audit.log (structured JSON events)
├── requirements.txt
├── data/
│   ├── source_docs/          # drop raw .pdf / .docx / .doc / .txt files here
│   ├── extracted_markdown/    # per-doc .md files, tables preserved (written every ingestion)
│   ├── state/                # ingestion_manifest.json (tracks what's already ingested)
│   └── vector_store/         # Chroma's persistent DB files
├── logs/
│   ├── app.log                # general operational logs (rotating)
│   └── audit.log               # structured JSON audit trail (rotating)
├── ingestion/                 # OFFLINE pipeline
│   ├── extract.py             # plain-text extraction (pdf/docx/doc/txt) — tables NOT preserved
│   ├── markdown_extract.py     # markdown extraction — tables preserved as proper pipe tables
│   ├── chunker.py               # recursive character chunking (500 tok / 50 tok overlap)
│   ├── rules.py                   # keyword rules, tier terms, chunk-level sensitive patterns
│   ├── classify.py                # document classification: rules first, LLM fallback; chunk validation
│   ├── metadata.py                 # chunk inheritance + per-role flags, tier, tier rank, review flags
│   ├── embedder.py                # pluggable embedding model (local ST by default)
│   ├── vector_store.py             # Chroma wrapper with metadata filtering, cosine similarity
│   ├── manifest.py                  # hash-based "new or changed file" detection
│   ├── pipeline.py                   # orchestrates the full ingestion flow
│   └── watcher.py                     # triggers pipeline.run_once() — polling or event-driven
└── query/                      # ONLINE pipeline
    ├── auth.py                  # authentication + role verification (6 roles, 4 tiers)
    ├── access_control.py          # compiles a User into the conjunctive role+clearance predicate
    ├── hybrid_retrieval.py          # dense + BM25 search, fused by Reciprocal Rank Fusion
    ├── reranker.py                   # cross-encoder reranking of the fused shortlist
    ├── llm_providers.py           # common LLM interface: GeminiProvider + OllamaProvider, shared retry
    └── pipeline.py                # auth -> role check -> query refinement -> retrieval -> LLM
    (retrieve() = steps 1-5 only, reused by evaluation/)

tests/
└── test_classification.py       # 44 checks: routing, failure handling, chunk rules, access control

evaluation/                    # retrieval + access-control evaluation (Precision/Recall/F1, leak testing)
├── metrics.py                  # precision/recall/F1 computation
├── eval_retrieval.py            # "did we find the right content?"
├── eval_access_control.py        # "did we ever leak unauthorized content?"
├── test_set.example.json          # copy -> test_set.json, fill in ground truth
└── test_set_access.example.json    # copy -> test_set_access.json, fill in forbidden sources
```

## 1. Ingestion pipeline (offline, runs only on new/changed documents)

```
Raw Documents → Markdown Extraction (tables preserved) → Save .md file
→ Recursive Character Chunking (500 tok / 50 tok overlap)
→ Embedding Model → Metadata Attachment + Automatic Role/Sensitivity Classification
→ Vector Store
```

**Tables are preserved.** Plain text extraction (`ingestion/extract.py`) flattens table
cells into unstructured, jumbled text — worse, python-docx's `.paragraphs` list
skips table content entirely, so tables are silently **lost**, not just mangled.
`ingestion/markdown_extract.py` fixes this: PDF tables are detected with `pdfplumber`
and DOCX tables are walked in document order (interleaved correctly with surrounding
paragraphs), and both are rendered as real Markdown pipe tables (`| col | col |`).
Every ingestion writes the resulting Markdown to `data/extracted_markdown/{doc_id}_{name}.md`
— an inspectable, durable record of exactly what got chunked and embedded — before chunking runs.

```bash
# See it directly: compare plain extraction (table lost) vs markdown extraction (table preserved)
python inspect_doc.py --file "data/source_docs/yourfile.docx" --raw
python inspect_doc.py --file "data/source_docs/yourfile.docx" --markdown
```

**"Only when new documents are added"** is enforced by `ingestion/manifest.py`:
every source file is hashed (SHA-256), and `IngestionPipeline.run_once()` diffs
the current directory listing against `data/state/ingestion_manifest.json`.
Unchanged files are skipped entirely — no re-extraction, re-chunking, or
re-embedding. You can therefore call `run_once()` as often as you like
(cron, Lambda, CI hook) without wasting compute.

Two ways to trigger it:

```bash
# One-off / cron-friendly:
python -m ingestion.pipeline

# Polling loop (checks every 60s, no-ops when nothing changed):
python -m ingestion.watcher poll

# Real-time, event-driven (requires `watchdog`, debounces bursts of file events):
python -m ingestion.watcher watch
```

### Re-ingesting an edited document

Chunk ids are positional (`{doc_id}::chunk-{n}`), so re-ingesting overwrites chunks
`0..n-1`. If the new version has *fewer* chunks, the leftovers from the old version would
otherwise stay searchable, so the pipeline records what's stored before writing, upserts the
new chunks, and only then deletes the stale ones (`stale_chunks_removed` in `audit.log`). Deleting
*after* a successful write means a failed upsert leaves the old version intact and the file
is retried on the next run, rather than the document disappearing.

### Classification: rules first, LLM only when needed

The whole **document** is classified once (`ingestion/classify.py`); its chunks inherit the label.

1. **Rules** — weighted keyword lists (`ingestion/rules.py`) score each role and tier. A clear answer
   consistent with policy is accepted and **the LLM is never called**. A document may belong to
   several roles (payroll → Finance + HR) when the combination is in `config.APPROVED_ROLE_PAIRS`.
2. **LLM fallback** — when no rule matches, only part of the answer is known (roles but no tier, or no
   department at all), or the matched roles conflict. One call per document, never per chunk.
3. **Policy check** — a pure check (`_policy_problems`); it never edits the answer. Anything it objects
   to is quarantined, not silently narrowed, converted or truncated.

**`all` is a scope, never inferred.** It means "approved for every active employee, within their
clearance" and exists only with an explicit `declared_scope="all"` **and** an authorised approver
(`documents:approve_org_wide`), at PUBLIC or INTERNAL only. A press-release-looking title, the PUBLIC tier,
or an LLM answering "all" is just a *proposal* recorded for the reviewer. PUBLIC is a sensitivity tier,
not a scope: a Finance document can be PUBLIC and stays Finance-only.

**Every failure quarantines.** Unknown owner, unreachable/unsure/garbled LLM, role conflict, unapproved or
oversized role combination, org-wide above INTERNAL → deny-all: no roles, no `all`, `restricted`,
`classification_status=needs_review`, `quarantined=true`. The classifier's proposal rides along for the human
reviewer and is never used for authorisation. Unknown sensitivity is RESTRICTED. Nothing assigns Executive.

**Chunk-level validation.** Chunks inherit the document label; `validate_chunk` may make one *stricter*
(raise the tier, narrow a multi-role audience, or — for an org-wide document — quarantine just that chunk
when it contains e.g. an SSN). Never looser. A property test checks 500 random chunks.

```bash
python inspect_doc.py --file "data/source_docs/yourfile.pdf" --classify   # preview, stores nothing
```

A manual assignment (`attach_metadata(allowed_roles=..., sensitivity_tier=..., org_wide_approved=...)`) goes
through the same validation; an invalid one is quarantined.

### Metadata stored per chunk (policy v2)
Identity: `doc_id`, `source`, `page`, `section`, `ingested_at`. Access: `allowed_roles` (`"hr,legal"`, `"all"`, or
`""` when quarantined), one flag per department (`role_hr` … `role_executive`), `role_all`, `org_wide_approved`,
`sensitivity_tier`, `sensitivity_rank` (`public`=0 … `restricted`=3). State: `quarantined`, `needs_review`
(mirrors it), `classification_status` (`classified`/`reclassified`/`manual`/`needs_review`),
`classification_method`, `chunk_override`, **`policy_version`** (2). Reviewer-only: `proposed_roles`,
`proposed_scope_all`, `proposed_tier`, `quarantine_reason`. A chunk **without** `policy_version=2` is legacy
and matches no query until migrated (see "Migrating legacy data").

## 2. Query pipeline (online, runs on every request)

```
User → Authentication → Role Verification → User Query → LLM Query Refinement
→ Embedding Model → Access-Filtered Hybrid Retrieval (dense + BM25 + RRF)
→ Cross-Encoder Reranking → Top-k Relevant Chunks → LLM → Generated Answer
```

```python
from query.pipeline import QueryPipeline

from query.auth import User
qp = QueryPipeline()
user = User(user_id="u-1", roles=["finance"], sensitivity_clearance="internal", is_active=True)  # the API builds this from the DB
result = qp.handle_query_for_user(user, "What is our refund policy?")
print(result.refined_query)  # the LLM-rewritten search query
print(result.answer)
```

- **Principal** (`query/auth.py`): an immutable `User(user_id, roles, sensitivity_clearance, is_active)`.
  Roles are explicit departments only (`all` is rejected at construction; no role implies another);
  clearance is stored separately. The FastAPI layer resolves it from PostgreSQL on every request;
  `retrieve_for_user` / `handle_query_for_user` take it directly. The old demo-token directory is gone.
- **Role verification**: gates whether the user may run this query at all
  (e.g. certain query types restricted to certain roles).
- **LLM query refinement** (`_refine_query`): rewrites the raw user question into a clearer,
  self-contained search query (resolves pronouns, expands ambiguous terms) before embedding it.
  Purely an enhancement — if the LLM call fails, it falls back to the original query untouched
  rather than failing the request.
- **Embedding model**: the refined query is embedded with the same model used at ingestion time.
- **Access control** (`query/access_control.py`, rule in `policy/access.py`): compiled into one **conjunctive**
  predicate —

  ```
  ACCESS = EXPLICIT_ROLE_MATCH AND CLEARANCE_ALLOWED AND NOT_QUARANTINED
  role_match = role_<r> for each of the user's OWN roles
               OR (role_all AND org_wide_approved AND rank <= INTERNAL)
  ```

  Evaluated *inside* retrieval (`where=`), so an unauthorized chunk is never a candidate, never ranked,
  never reranked, never sent to the LLM. Executive and HR have **no** special case. The pipeline then
  re-checks every hit with the same policy **before reranking and again before the LLM context is built**
  (`authorization_violation_detected` is audited if it ever drops one). `VectorStore` refuses a missing
  filter (`where=None` means "everything" in Chroma). A principal with no valid role, or an inactive one,
  retrieves nothing and never reaches the embedder or LLM.
- **Hybrid retrieval** (`query/hybrid_retrieval.py`): dense (cosine) and BM25 search run over the
  *same* authorized set and fuse by Reciprocal Rank Fusion, `RRF(d) = Σ 1/(k + rank_i(d))`, `k=60`.
  Ranks are fused, not scores (cosine and BM25 are on incomparable scales); agreement between
  methods outranks a single method's pick. Dense handles paraphrase; BM25 catches exact identifiers.
- **Cross-encoder reranking** (`query/reranker.py`): the fused shortlist (30) is rescored by
  `cross-encoder/ms-marco-MiniLM-L-6-v2`, which jointly encodes (query, chunk) — finer ordering,
  too slow for the full set, hence shortlist only.
- **Top-k relevant chunks**: the reranked `top_k` hits.
- **LLM → generated answer**: `_call_llm` calls whichever provider is configured (Gemini or Ollama — see
  below) with the retrieved chunks as grounding context, retrying on transient errors.

**Graceful degradation:** if `rank_bm25` or the cross-encoder isn't installed, or hybrid retrieval
throws, the query doesn't fail — it falls back to dense-only (`retrieval_mode` = `dense_only` /
`hybrid_no_rerank` in the audit log). Disable with `QueryPipeline(enable_hybrid_retrieval=False)`.

### Switching between Gemini and Ollama

`query/llm_providers.py` defines one common interface (`BaseLLMProvider`) that both `GeminiProvider`
(cloud) and `OllamaProvider` (local) implement — `_generate(prompt)`, `is_transient(error)`,
`is_rate_limited(error)`. `QueryPipeline` only ever calls `generate_with_retry(prompt, self.llm_provider)`;
it has no idea which provider it's holding, so the retry loop, `_refine_query`, and `_call_llm` never
need to change when you switch backends. The only thing that changes is which provider object gets
constructed.

**Switch via `.env` (no code changes):**
```
LLM_PROVIDER=gemini   # or: ollama
```
`QueryPipeline()` reads this through `get_llm_provider()` automatically.

**Or pass a provider explicitly (e.g. to mix providers, or for tests):**
```python
from query.pipeline import QueryPipeline
from query.llm_providers import OllamaProvider, GeminiProvider

qp = QueryPipeline(llm_provider=OllamaProvider(model="llama3.2"))     # local, no API key
qp = QueryPipeline(llm_provider=GeminiProvider(model="gemini-2.5-flash"))  # cloud
```

Running with Ollama requires `ollama serve` running locally and the model already pulled
(`ollama pull llama3.2`) — no `GEMINI_API_KEY` needed in that mode. Each provider defines its own
notion of a "transient" error (Gemini: rate limits/5xx/network; Ollama: connection-refused/timeout/
model-still-loading), so retry behavior stays sensible for either backend without any shared-code changes.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env   # then fill in GEMINI_API_KEY (if LLM_PROVIDER=gemini)
# Legacy .doc support additionally needs one of: antiword, libreoffice (system packages)
```

`.env` is loaded automatically by `config.py` (via `python-dotenv`), so every
entry point — `run_query.py`, `app/`, `ingestion/pipeline.py`,
`ingestion/watcher.py` — picks up the keys without extra setup. It's already
listed in `.gitignore` so it won't get committed.

### Identity
There are no built-in users or tokens. Create accounts with `python -m app.cli create-user` (or
`seed-demo`, development only, password from `DEMO_PASSWORD`). See "Enterprise backend" below.

## Fallbacks & resilience

Every external call in both pipelines is wrapped with retries — so a
transient network blip or a rate limit doesn't fail the whole
request/ingestion run.

**Query pipeline (`query/pipeline.py`, `query/llm_providers.py`):**
- **Embedding call**: retried with exponential backoff (`embed_retries`, default 2).
- **Vector store query**: retried with exponential backoff (`retrieval_retries`, default 2). Empty results (no matching docs) are returned as-is, not retried — that's not a failure, just nothing to show.
- **LLM generation**: retried up to `llm_max_retries` (default 4) with exponential backoff, via the shared `generate_with_retry(prompt, provider)` loop in `query/llm_providers.py` — the same retry logic applies regardless of which provider is configured. Each provider decides what counts as transient for itself: **Gemini** flags rate limits (`429`, `quota`, `resource_exhausted`) for a longer backoff and timeouts/5xx for normal backoff; **Ollama** flags connection-refused/timeout/model-still-loading as transient (it has no concept of rate limits). Non-transient errors (bad request, invalid API key) fail immediately instead of wasting retries. If the provider is still failing after all retries, the pipeline doesn't error the request out — it returns the raw retrieved excerpts instead, with `QueryResult.degraded=True` so the caller can show an "answer generation unavailable" notice.

Tune retry behavior:
```python
from query.pipeline import QueryPipeline

qp = QueryPipeline(llm_max_retries=6)  # more patience under heavy rate limiting
```

**Ingestion pipeline (`ingestion/pipeline.py`):**
- Embedding and vector-store-write steps are retried with exponential backoff per file.
- Failures are isolated per file — one bad/unreachable document doesn't block the rest of the batch, and is only marked "ingested" in the manifest on success, so it's automatically retried on the *next* run instead of being silently skipped.

## Evaluating retrieval quality (Precision / Recall / F1)

Two separate evaluations under `evaluation/`, both directly matching your synopsis's evaluation
section (retrieval accuracy, false-positive/false-negative rates, leak testing):

**1. Retrieval accuracy** — "did we find the right content?"
```bash
cp evaluation/test_set.example.json evaluation/test_set.json
# edit test_set.json: real queries + which sources/chunks are actually relevant
python -m evaluation.eval_retrieval --test-set evaluation/test_set.json --top-k 5
```
Reports Precision@k, Recall@k, and F1, per query and macro-averaged. You define ground truth two ways:
`relevant_sources` (document-level, easier to label by hand) or `relevant_chunk_ids` (chunk-level,
more precise — get exact IDs with `python inspect_doc.py --file <path> --stored`).

**2. Access-control leak testing** — "did we ever return content this user isn't authorized to see?"
```bash
cp evaluation/test_set_access.example.json evaluation/test_set_access.json
# edit: for each (query, user) pair, list forbidden_sources that must NEVER appear
python -m evaluation.eval_access_control --test-set evaluation/test_set_access.json
```
Reports a leak rate (fraction of queries where a forbidden source leaked through) and flags exactly
which sources leaked, for exactly which query/user — this is the false-positive-rate metric for RBAC
itself, distinct from retrieval relevance. It can also flag over-blocking (`expected_accessible_sources`
that never showed up), which usually means a `sensitivity_tier`/`allowed_roles` metadata mismatch.

Both scripts run through `QueryPipeline.retrieve()` — the exact same auth → role-check → refine →
embed → cosine-similarity-search path a real query uses — with `enable_query_refinement=False` by
default so results are deterministic and don't cost an LLM call per test item. `handle_query()` (used
by `run_query.py`/`api.py`) calls `retrieve()` internally and then adds the final LLM generation step.

## Checking extracted / chunked / stored content

`inspect_doc.py` lets you verify each stage of ingestion without re-running embedding or writing anything:

```bash
# Plain extraction (tables NOT preserved — for comparison/debugging only)
python inspect_doc.py --file "data/source_docs/Major project Synopsis.pdf" --raw

# Markdown extraction — tables ARE preserved, and this writes the .md file to disk.
# This is what actually gets chunked.
python inspect_doc.py --file "data/source_docs/Major project Synopsis.pdf" --markdown

# How it would be split into chunks (500 tok / 50 tok overlap) — still no storage
python inspect_doc.py --file "data/source_docs/Major project Synopsis.pdf" --chunks

# What's actually sitting in the vector store right now (i.e. what a query can retrieve)
python inspect_doc.py --file "data/source_docs/Major project Synopsis.pdf" --stored
```

`--stored` looks the document up by `doc_id` (the same hash-of-path used at ingestion) directly against Chroma's metadata — no embedding call needed — so it's the fastest way to confirm ingestion actually wrote what you expect, or to check for the stale-chunk issue if you've been editing a document (see `VectorStore.delete_by_doc_id`).

## Logging

Two separate log files, both under `logs/` and both rotating (5MB per file, 5 backups kept):

- **`logs/app.log`** — general operational logging (info/warning/error), human-readable. Same content as what prints to the console, kept for later debugging.
- **`logs/audit.log`** — structured, newline-delimited JSON. One line per security/activity event, matching the "Audit Logs / Query Logs / Access Logs / Monitoring" component in the RB-RAG architecture. Events currently logged:

  | Event | When | Fields |
  |---|---|---|
  | `auth_success` / `auth_failed` | Every authentication attempt | `user_id`, `roles`, `clearance` (or just a token prefix on failure) |
  | `role_verification_passed` / `role_verification_failed` | After auth, before any retrieval | `user_id`, `required_roles` |
  | `query_submitted` | Every query, right after role check | `user_id`, `query` |
  | `query_refined` | Only if the LLM rewrote the query | `original_query`, `refined_query` |
  | `retrieval` | After the cosine similarity search | `chunk_count`, `sources`, `doc_ids`, `similarities` |
  | `answer_generated` | After the final LLM call | `degraded` (True if the LLM failed and raw excerpts were returned instead), `answer_length` |
  | `document_ingested` | Ingestion pipeline, per file | `doc_id`, `source`, `chunk_count` |
  | `document_ingestion_failed` | Ingestion pipeline, per file | `source`, `reason` |

  Being newline-delimited JSON, it's directly loadable with `pandas.read_json("logs/audit.log", lines=True)`, `jq`, or any log-shipping tool — useful for the "false-positive/false-negative analysis" and "leak testing" your synopsis's evaluation section calls for, since you can reconstruct exactly which chunks were returned to which user for any query.

Both logs are configured in `logging_setup.py` and initialized automatically the first time any pipeline module is imported — no manual setup needed. Tune `LOG_LEVEL`, `LOG_MAX_BYTES`, `LOG_BACKUP_COUNT` in `config.py` (or set `LOG_LEVEL=DEBUG` in `.env` for more verbose app.log output).

## Extending

| Want to change...            | Edit...                                   |
|-------------------------------|--------------------------------------------|
| Chunk size / overlap           | `config.py` (`CHUNK_SIZE_TOKENS`, `CHUNK_OVERLAP_TOKENS`) |
| Embedding model / provider      | `ingestion/embedder.py`                    |
| Vector DB backend                | `ingestion/vector_store.py`                |
| Add a new input file type         | `ingestion/extract.py`                     |
| Access-control granularity         | `ingestion/metadata.py`, `query/auth.py`, `query/pipeline.py._build_access_filter` |
