# MAJOR / MINOR PROJECT REPORT

## RB-RAG: Role-Based Secure Retrieval-Augmented Generation

Secure Knowledge. Authorized Intelligence.

Submitted in partial fulfilment of the requirements for the award of degree

AMITY SCHOOL OF ENGINEERING AND TECHNOLOGY

| Submitted by | Supervised by |

| --- | --- |

| [Student Name] / [Student Roll Number] | [Faculty Name] / [Designation] |

AMITY UNIVERSITY PUNJAB

MOHALI, INDIA  |  2026

# CONTENTS

1. Introduction
2. Methodology
3. Tools and Technologies
4. Implementation
5. Major Findings / Outcomes / Output / Results
6. Conclusion and Future Scope
7. Detailed System Walkthrough
8. What the Main Technical Terms Mean
9. How a File Becomes Searchable
10. How a Question Turns into an Answer
11. Policy Explained with Examples
12. API and Data Responsibilities
13. Identity and Session Lifecycle
14. Migration and Compatibility
15. Evaluation Metrics
16. How to Read the Repository Outputs
17. Running the System
18. Design Strengths and Trade-offs
19. Glossary

References

Appendices

The section names follow the supplied report format. Student and supervisor details remain editable because they were not in the project files.

# 1. Introduction

## 1.1 Project Background

Organizations store policies, contracts, reports and technical records across departments. Conventional search can return useful passages without determining whether the requester may see them. Retrieval-Augmented Generation (RAG) retrieves source text for a language model; RB-RAG adds identity, role, clearance and document-governance checks to retrieval and generation.

## 1.2 Aim and Objectives

The project implements an enterprise knowledge assistant that ingests documents, classifies ownership and sensitivity, retrieves authorized evidence and produces cited answers through a web application and API.

- Support PDF, DOCX, TXT and CSV ingestion.

- Extract, chunk, classify, embed and index documents.

- Enforce department roles and sensitivity clearance with deny-by-default quarantine.

- Combine semantic and lexical retrieval, rerank results and ground generated answers in sources.

- Provide authentication, user administration, document review, audit events and browser workflows.

- Provide evaluation tools for relevance, classification and access leakage.

## 1.3 Scope

The analyzed system includes the FastAPI backend in RAG_INGESTION and the Next.js frontend in the adjacent rb-rag_v2_frontend project. PostgreSQL, Chroma and model providers are integration dependencies. This report analyzes source code and existing repository artifacts; no fresh deployment or benchmark was run for this report.

## 1.4 Access Policy

The policy requires an explicit role match and permitted clearance, while excluding quarantined content. Organization-wide access is an approved document scope, not an employee role. Roles are finance, HR, legal, engineering, sales and executive. Clearance is modeled separately as public, internal, confidential or restricted.

![Report diagram 1](assets/figure_1.png)

Figure 1. High-level application architecture.

# 2. Methodology

## 2.1 Analysis Method

The design separates background ingestion from online query processing. Shared metadata and a single policy function connect the stages. Analysis traced entry points, pipeline modules, routers, services, policy, state manifests, migration artifacts, frontend API contract and audit events.

## 2.2 Ingestion Workflow

![Report diagram 2](assets/figure_2.png)

Figure 2. Source document to governed index.

Ingestion extracts content, chunks text, classifies ownership and sensitivity, attaches metadata, creates embeddings and writes vectors. A hash manifest avoids reprocessing unchanged files. Ambiguity results in quarantine and review. Upload status exposes processing stages.

## 2.3 Query Workflow

![Report diagram 3](assets/figure_3.png)

Figure 3. Authorized query path.

Authentication loads current roles and clearance from the database. Retrieval applies access filters, combines dense and BM25 candidates using Reciprocal Rank Fusion, reranks with a cross-encoder, rechecks authorization before LLM context assembly and returns a generated answer with citations.

## 2.4 Security and Evaluation

![Report diagram 4](assets/figure_4.png)

Figure 4. Defense in depth.

Authorization is applied in vector metadata filtering, before reranking, before LLM context construction and through database constraints. The evaluation package computes precision, recall and F1, classification results and leak checks against supplied ground truth. Example test sets are templates; no populated benchmark results were found.

The checked-in manifest lists 100 documents and 539 chunks. The stored dry-run report covers 100 documents / 539 chunks: 83 retained, 1 reclassified, 16 quarantined for review, 0 failed. These are repository artifacts, not a fresh run.

# 3. Tools and Technologies

| Layer | Technology | Purpose |

| --- | --- | --- |

| Web | Next.js 16, React 19, TypeScript, Tailwind | Chat, login, document, review and user screens. |

| API | Python, FastAPI, Pydantic, Uvicorn | REST interface, schemas and upload processing. |

| Database | PostgreSQL, SQLAlchemy 2, Alembic | Accounts, sessions, permissions and application records. |

| Vector search | ChromaDB | Embedding storage and metadata-filtered similarity. |

| Lexical search | rank_bm25 | BM25 retrieval over authorized candidates. |

| Models | sentence-transformers; Gemini/Ollama provider | Embeddings, reranking and answer generation. |

| Document processing | pdfplumber, pypdf, python-docx, tiktoken | Extraction and token-aware chunking. |

| Security | Argon2id, HS256 JWT, policy/access.py | Password hashing, session tokens and authorization. |

| Operations | watchdog, JSON audit, pytest | File change detection, auditing and automated checks. |

## 3.1 Main Modules

| Module | Responsibility |

| --- | --- |

| ingestion/ | Extraction, chunking, classification, embeddings, vector store and watcher. |

| query/ | Authentication, access filters, hybrid retrieval, reranking and LLM. |

| policy/ | Central authorization rule. |

| app/ | Services, models, routers, security and CLI. |

| migration/ | Legacy vector metadata conversion and validation. |

| evaluation/ | Retrieval, classification and access-control harnesses. |

| Frontend src/ | API client, session state and user workflows. |

# 4. Implementation

## 4.1 Backend API

The FastAPI application factory mounts auth, users, documents, reviews and chat routers. SQLAlchemy services handle business operations. Lazy factories defer vector, embedding and query components. Health and readiness endpoints distinguish process health from database readiness.

## 4.2 Authentication and Authorization

Passwords use Argon2id. Short-lived JWT access tokens omit role and clearance claims; the backend reads current authorization from the database. Opaque refresh tokens are hashed at rest, rotated on use and stored in an HttpOnly SameSite=Strict cookie. Administrative permissions are distinct from document roles, and users cannot edit their own role or clearance.

## 4.3 Upload and Review

Uploads are allow-listed, sniffed against claimed type and size-limited during streaming. Stored names are generated by the server. Documents remain deny-all until classification and required approval are resolved. The lifecycle includes extraction, chunking, classification, embedding, indexing, review, completion and failure.

## 4.4 Retrieval and Frontend

Dense and BM25 results are fused with Reciprocal Rank Fusion and ranked by a cross-encoder. Authorization is rechecked at sensitive boundaries. The frontend uses a same-origin API rewrite; the browser does not supply authoritative roles or clearance. Screens include sign-in, chat, documents, review and user administration.

## 4.5 Migration and API Surface

Alembic manages the relational schema. Migration stages a new vector collection, reuses text and embeddings, validates identifiers and policy metadata, then swaps while preserving a backup for recovery. The dry-run report and the smaller applied migration report describe separate states.

| Area | Representative operations |

| --- | --- |

| Auth | Login, refresh, logout, change password, current user. |

| Users | List, create, update, deactivate/reactivate. |

| Documents | Upload, list, status, delete and policy update. |

| Review | List and resolve pending items. |

| Chat | Submit questions and manage conversations. |

# 5. Major Findings / Outcomes / Output / Results

## 5.1 Repository Evidence

| Artifact | Observed result | Meaning |

| --- | --- | --- |

| Manifest | 100 documents; 539 chunks | Repository state snapshot. |

| Migration dry run | 100 docs / 539 chunks | Saved dry-run artifact. |

| Disposition | 83 retained; 1 reclassified; 16 quarantined | Quarantine captures ambiguous legacy ownership. |

| Legacy broad scope | 12 documents / 51 chunks | Evidence motivating explicit organization-wide approval. |

| Applied artifact | 3 documents / 9 chunks; already-v2 | Separate smaller migration state. |

| Audit log | 160 query submitted; 144 retrieval; 4 answer generated; 16 denied | Combined historical events, not a controlled benchmark. |

![Report diagram 5](assets/figure_5.png)

Figure 5. Stored migration dry-run counts; not model-quality scores.

## 5.2 Implemented Outcomes

- Database-backed API and browser-based RAG workflow are present in source.

- Role and clearance metadata are applied to retrieval.

- Uncertain classifications and legacy records can be quarantined for review.

- Migration supports staging, validation, backup, recovery and rollback.

- Evaluation distinguishes relevance, classification and unauthorized access.

## 5.3 Limitations and Risks

- Extracted Markdown contains plaintext document copies; filesystem permissions must protect it.

- Previously generated conversation answer text may retain information after access revocation even when citations are redacted.

- BM25 is rebuilt per request and may become costly as the corpus grows.

- User administration can grant roles; production governance may need SSO and multi-person approval.

- No populated benchmark results were found; accuracy and leak-rate claims require measured runs.

# 6. Conclusion and Future Scope

## 6.1 Conclusion

RB-RAG joins document processing, retrieval, a database-backed API and a role-aware web client. Its defining design separates relevance from authorization and carries clearance and quarantine decisions into retrieval and generation. The repository includes a 100-document/539-chunk manifest and a dry run that sends 16 records to manual review. These artifacts do not establish production reliability, answer quality or a measured zero-leak guarantee.

## 6.2 Future Scope

- Build versioned retrieval, classification and access-control ground-truth suites and publish metrics with sample sizes.

- Add enterprise SSO, invitation-based onboarding and stronger approval separation for role grants.

- Protect extracted text and backups with least-privilege storage controls.

- Benchmark at scale and cache BM25 by the complete authorization filter.

- Monitor ingestion latency, failures, review backlog, retrieval latency and provider cost.

- Define conversation retention and deletion on access revocation.

- Automate deployment, backup/restore and disaster-recovery exercises.

# Detailed System Walkthrough

## 7. What the main technical terms mean

### 7.1 Retrieval-Augmented Generation

A language model is good at composing language, but its built-in training knowledge is not the same as an organization's current, private records. RAG gives the model a small set of retrieved passages at question time. The system first searches its own indexed documents; then the model drafts an answer using those passages as context. In RB-RAG, this is not a general-purpose chatbot that can browse every indexed file. The search stage is constrained by the authenticated person's current policy before content is sent to the answer model.

A useful mental model is a librarian: authentication checks who is asking, the policy check decides which shelves that person may use, retrieval finds relevant pages on those shelves, and the language model summarizes those pages. The model does not make the access decision.

### 7.2 Document, chunk, embedding and vector

A **document** is the uploaded or watched file as a whole, such as a policy PDF. A **chunk** is a smaller piece of extracted text that is indexed independently. Splitting makes retrieval more focused: a long agreement can have one chunk about termination and another about confidentiality. Each chunk carries the source identifier and policy metadata so a search result can be traced and authorized.

An **embedding** is a list of numbers produced by a sentence-transformer model from text. The numbers represent semantic features. Texts with related meaning tend to have nearby vectors, even when they do not share the same exact words. A **vector store** keeps the vectors alongside their text and metadata and can return nearby vectors for a query. Here, ChromaDB is configured as a persistent local collection. The default embedding model in `config.py` is `sentence-transformers/all-MiniLM-L6-v2`; embeddings are normalized and created in batches.

### 7.3 Roles, clearance, permission and scope

These words describe separate questions:

| Concept | Question it answers | Example |
|---|---|---|
| Role | Which departmental content may this employee read? | `engineering` |
| Clearance | What maximum sensitivity may the employee read? | `confidential` |
| Administrative permission | Which management action may the employee perform? | `documents:review` |
| Document scope | Is this document assigned to named departments or explicitly organization-wide? | `engineering` or approved `all` |
| Quarantine | Is the content withheld until a human resolves uncertainty? | Unknown owner becomes deny-all |

Having an administrative permission does not automatically provide access to content. Holding the executive role does not automatically grant finance, HR, legal, engineering or sales access. HR's ability to administer some user settings does not turn HR into a universal document reader. The word `all` belongs to the document-scope field; it is rejected as an employee role.

## 8. How a file becomes searchable

### 8.1 Entry paths

The project supports two ingestion entry paths. The web path begins at `POST /api/documents/upload`. The backend streams the file, checks its allowed extension, measures the bytes while reading, validates that the content resembles the claimed format, calculates SHA-256, and saves it with a generated name. It creates a database record and a policy record in a quarantined, deny-all state before scheduling background processing. The filename supplied by the user is sanitized for display and is not used as the stored path.

The filesystem path scans the configured source directory. The manifest stores file hashes and previously ingested chunk counts. On a run, the pipeline compares current hashes with recorded hashes; unchanged files can be skipped and changed files are reprocessed. A watcher can invoke this path when files are added or changed. The manifest is an operational convenience, while the database and vector metadata have separate roles in the API-backed path.

### 8.2 Extraction

The extractor converts source formats into text blocks. The Markdown-aware path preserves document structure and tables as Markdown tables. This helps keep row and column relationships understandable to both a reviewer and a model. The extracted Markdown is also saved as an inspectable sidecar file. That copy is convenient for troubleshooting, but it is plaintext and must be protected with suitable filesystem permissions.

A malformed or empty file cannot safely proceed as if it had usable content. Upload validation and the pipeline's error handling mark processing failures, keep a safe status for the document, and avoid retaining partially indexed chunks when processing fails.

### 8.3 Chunking

The default chunk target is about 500 tokens with 50 tokens of overlap. A token is a text unit used by model tooling; it is not always identical to a word. The chunker tries paragraph boundaries first, then line, sentence and word-like boundaries, and finally raw characters when necessary. This recursive strategy tries to avoid cutting a document at arbitrary positions unless the earlier boundaries cannot fit the size limit.

Overlap repeats a short tail from one chunk at the start of the next. For example, if a rule begins at the end of chunk A and its exception begins just after the boundary, the repeated context can help chunk B remain interpretable. More overlap can increase storage and repeated passages; less overlap can make boundary-spanning facts harder to retrieve. The chosen 500/50 values are project configuration defaults, not values derived from the reported benchmark.

### 8.4 Classification and per-chunk policy

The classifier determines the likely owning department(s), sensitivity tier and whether review is required. The implementation uses configured keyword/rule checks first and has an LLM-based fallback for cases rules cannot classify. The LLM's proposal does not bypass policy validation. A result must satisfy the policy invariants: roles must come from the six allowed roles; ordinary live content needs at least one explicit role; and an `all` scope must be explicit, approved and no more sensitive than internal.

If the owner or sensitivity cannot be determined safely, the system chooses the restrictive outcome: quarantine with no roles and restricted sensitivity, then route the document for review. This is called **fail closed**: uncertainty reduces access rather than broadening it. Classification stores a method and reason so reviewers can understand why a document was flagged.

Document-level metadata is copied to each chunk so the vector database can filter chunks during search. Some content may contain a sensitive passage even when most of a document is ordinary. Chunk-level checks can tighten a chunk's tier or quarantine it. Tightening means a chunk can become harder to access than its parent document; it must not become more permissive than the document's policy. The project records chunk overrides and quarantined chunk counts for this reason.

### 8.5 Embedding and indexing

After text and metadata are prepared, the embedder converts the chunk texts into normalized vectors in batches. The vector-store wrapper then writes identifiers, text, vectors and metadata into the `rag_documents` Chroma collection. Document IDs are stable within ingestion; chunk IDs include a document ID and a chunk position. When a changed document produces fewer chunks, old IDs beyond the new range must be removed so obsolete text does not remain searchable. The pipeline removes such stale chunks only after the replacement upsert succeeds.

The sequence below shows the order and the safety boundary around review:

```mermaid
flowchart LR
  F[File] --> V[Validate and store]
  V --> X[Extract text and tables]
  X --> C[Chunk with overlap]
  C --> P[Propose roles and tier]
  P --> G{Policy valid and clear?}
  G -->|No| Q[Quarantine and review]
  G -->|Yes| M[Attach policy to chunks]
  Q --> E[Embed]
  M --> E
  E --> I[Index in Chroma]
  I --> S[Update status and audit]
```

### 8.6 Statuses and reviewer workflow

The document status tells the user what processing is doing: `UPLOADED`, `EXTRACTING`, `CHUNKING`, `CLASSIFYING`, `EMBEDDING`, `INDEXING`, followed by an outcome such as `COMPLETED`, `NEEDS_REVIEW` or `FAILED`. The document policy and processing status are related but not interchangeable. A completed processing task means the pipeline ran; it does not necessarily mean every chunk is readable by every person.

A reviewer with the document-review permission can inspect proposed classifications and decide the policy. An uploader may see processing status for their own file without automatically seeing its protected content or policy details. The review decision is written to PostgreSQL and the corresponding metadata projection in Chroma must be updated so the next search uses the new decision.

## 9. How a question turns into an answer

### 9.1 Request and identity

The browser sends a chat request containing the message and, when continuing a conversation, its conversation identifier. It does not send its own assertion of roles, clearance or administrative permissions. The backend validates the access token, resolves the current account and loads its current authorization state from PostgreSQL. This matters because role changes take effect without waiting for an old JWT claim to expire.

### 9.2 Optional query refinement

The query pipeline can ask the configured language model to refine a question into a search-friendly query. Refinement can help when a question is conversational or uses an abbreviation, but it is an optional stage and adds model latency. Retrieval evaluation turns refinement off so retrieval quality can be measured without a changing LLM rewrite on every test query.

### 9.3 Build an access filter before searching

The pipeline translates the user's roles and clearance into a Chroma metadata filter. It requires the current policy version, a non-quarantined state, no review-needed marker, a sensitivity rank at or below the user's clearance, and a role match. A role match is one of the user's explicit roles, or the separate approved organization-wide document scope when all its conditions are satisfied.

A malformed or old metadata record is not treated as open content. Legacy records without the current policy version do not match. A user with no valid role receives an unsatisfiable filter. The vector-store wrapper also refuses an ordinary retrieval call without a filter; an unfiltered read has to be explicitly marked as administrative. These checks address a subtle but important bug class: in Chroma, an absent filter can mean search all records.

### 9.4 Dense and lexical retrieval

RB-RAG uses two complementary ways to find candidate chunks:

- **Dense search** embeds the query and finds nearby document vectors. It handles paraphrases and related meanings. A question like “who can approve remote work?” may find a policy passage even if it says “authorization for telecommuting.”
- **BM25 lexical search** compares query terms against the authorized corpus text. It is useful for exact names, clause numbers, uncommon acronyms and IDs that an embedding may not rank highly.

Both searches receive the same authorization predicate. BM25 reads the set returned by the access-filtered vector store; it is not a separate route around authorization. The code defaults to up to 30 dense and 30 BM25 candidates. Those are candidate limits, not the final number of passages shown to the model.

### 9.5 Reciprocal Rank Fusion

Dense similarity and BM25 scores use different numeric scales, so adding their raw scores would be misleading. Reciprocal Rank Fusion (RRF) combines ranks instead. For a chunk `d`, its score is the sum of `1 / (k + rank)` across the ranked lists in which it appears; the configured constant is 60. A passage ranked well by both searches is rewarded for agreement, while a strong match in either search can still be retained. This creates a shortlist for the next stage.

### 9.6 Cross-encoder reranking

A cross-encoder reads the question and candidate passage together and scores their relationship. Unlike the embedding model, which encodes texts separately for fast search, a cross-encoder can inspect the actual pair in more detail. It is slower, so it is applied only to the fused shortlist. Reranking changes order; it cannot recover a relevant passage that never entered the shortlist. The configured model is `cross-encoder/ms-marco-MiniLM-L-6-v2`.

### 9.7 Recheck, answer and citations

Every retrieved hit is checked against the central policy function again before reranking and again before it is assembled into the language-model context. These repeated checks are defense in depth: if the vector filter or stored metadata is wrong, a hit can still be rejected before the model sees it. The final prompt receives authorized passages, and the language-model provider produces the answer. Returned sources are tied to the retrieved chunks so the interface can display citations.

The provider abstraction supports Gemini and Ollama configuration. This is a provider boundary, not proof that both are currently configured or available in a particular deployment. If answer generation cannot complete after retries, the architecture guide describes a degraded response based on authorized excerpts. Any such fallback still must not bypass authorization.

## 10. Policy explained with concrete examples

Assume a user is active, has the `engineering` role and `internal` clearance:

| Content policy | Decision | Why |
|---|---|---|
| Engineering, internal | Allow | The role matches and the tier is within clearance. |
| Finance, internal | Deny | Sensitivity is low enough, but there is no role match. |
| Engineering, confidential | Deny | Role matches, but the user's clearance is too low. |
| Approved organization-wide, public | Allow | The explicit scope is approved and within its tier ceiling. |
| Organization-wide, confidential | Invalid / deny | Organization-wide material cannot exceed internal. |
| Unknown owner, quarantined | Deny | Quarantine carries no roles and is not searchable to employees. |
| Legacy metadata missing policy version | Deny | The current access contract cannot be verified. |

This illustrates why **role and clearance are conjunctive**: satisfying only one is insufficient. It also shows why `public` does not automatically mean organization-wide. Public describes sensitivity; the scope and approval describe audience.

## 11. API and data responsibilities

### 11.1 Frontend and same-origin API

The frontend is a Next.js App Router application written in TypeScript and React. Its API client is the one place that maps the backend's snake_case JSON fields into the UI's camelCase types. The browser sends requests to `/api/...` on its own origin; the Next.js rewrite forwards those requests to `BACKEND_URL`. This keeps the refresh cookie first-party in the documented setup and avoids needing a cross-origin browser session.

The client retries an ordinary request once after a 401 by refreshing the session. Concurrent calls share a single refresh operation. It includes the `X-Requested-With` marker on cookie-authenticated endpoints. Page navigation may hide actions the user cannot perform, but this is a usability feature; it is not the authorization boundary. The backend checks the action again.

### 11.2 Backend layers

The FastAPI application factory assembles routers and shared services. Routers parse and validate HTTP input; services coordinate database changes and the ingestion or query pipeline; SQLAlchemy models describe relational records; policy code makes document authorization decisions. This separation keeps HTTP-specific details out of the core access predicate and allows services to be exercised with injected dependencies.

The API areas are:

| API area | Typical user task | Authorization concern |
|---|---|---|
| Authentication | Sign in, refresh, sign out, change password, view own session | Validate credentials and session state. |
| Users | Create, edit, deactivate or reactivate accounts | Requires user-management authority; self-role/clearance changes are blocked. |
| Documents | Upload, list, inspect status, remove, update policy | Listing and detail are filtered by read or review visibility. |
| Reviews | Resolve uncertain classification | Requires document-review permission; write an auditable decision. |
| Chat | Ask questions and manage conversations | Every query is tied to the current authenticated principal. |

### 11.3 PostgreSQL and Chroma are not interchangeable

PostgreSQL is the authoritative store for identities, roles, permissions, refresh sessions, document records, review state, policy and conversations. Alembic migrations version its schema. Database constraints provide another place to reject invalid policy combinations.

ChromaDB stores searchable chunk text, embeddings and metadata needed to filter search quickly. Its metadata is a projection used by retrieval, not the authority for who a person is. When an authorized reviewer changes a policy, the relational policy and searchable projection must remain in sync. The migration code validates this relationship when converting old metadata.

## 12. Identity and session lifecycle

1. A user submits email and password to the login endpoint.
2. The backend checks the password against its Argon2id hash and applies account/lockout rules.
3. On success, it returns a short-lived access JWT and sets a longer-lived opaque refresh token in an HttpOnly cookie.
4. The browser keeps the access token in JavaScript memory only. The refresh token is inaccessible to page JavaScript.
5. If the page reloads, the auth provider attempts session restoration through the refresh cookie.
6. A refresh token is rotated when used; the prior token is no longer valid. Reuse of a rotated token revokes the token family/session.
7. Each API request resolves current roles, clearance and permissions from the database rather than trusting claims copied into an old access token.
8. Logout or password change revokes session capability according to the backend service and clears the browser's in-memory token.

The refresh cookie's `HttpOnly` property helps prevent JavaScript from reading it; `SameSite=Strict` and the required request marker help constrain cross-site cookie use. They do not replace secure deployment, HTTPS, secret management, or protection from all cross-site scripting risks.

## 13. Migration and compatibility

Older metadata used a broader access model, including a legacy `all` role in some records. The migration treats that metadata as untrusted rather than assuming it is safe. It stages a replacement collection, carries forward stored text and embeddings so it need not re-embed every passage, rewrites and validates policy metadata, and checks that the new policy does not widen access. It preserves a legacy backup until finalization so rollback/recovery is possible if validation or swapping is interrupted.

The saved dry-run output reports 100 documents and 539 chunks, with 83 retained, 1 reclassified and 16 quarantined for manual review. It also records 12 documents and 51 chunks as legacy organization-wide. These outcomes make the operational trade-off visible: uncertain records are not silently exposed, but they create a reviewer workload. The separate applied report in `data/state/migration_report.json` covers only three already-v2 documents and nine chunks; it is not the result of applying the 100-document dry run.

The report files are snapshots from different times and data roots. Their counts should not be added together or presented as one synchronized current database total. The repository's `docs/state/ingestion_manifest.json` is a separate 100-document/539-chunk manifest snapshot.

## 14. What the evaluation metrics mean

### 14.1 Retrieval relevance

The retrieval evaluator compares returned chunk IDs or source names with human-provided relevant IDs/names. For a query:

- **Precision** = relevant items retrieved / all items retrieved. High precision means fewer irrelevant passages in the result set.
- **Recall** = relevant items retrieved / all items marked relevant. High recall means fewer known relevant passages were missed.
- **F1** = harmonic mean of precision and recall; it is high only when both are reasonably high.

The code macro-averages metrics across queries, so each query contributes equally regardless of how many relevant sources it has. The evaluation disables query refinement by default so the retrieval stage can be compared without an LLM rewrite changing every test query. A meaningful score needs a populated, reviewed test set and the matching corpus/index state.

### 14.2 Classification correctness and access risk

The classification evaluator compares predictions with rows marked confirmed by a human. It distinguishes a **leak risk** (too broad a role audience or too low a sensitivity tier) from **over-restriction** (too narrow an audience or unnecessarily high sensitivity). Over-restriction is safer than leakage but can prevent legitimate work. Proposed organization-wide content that is awaiting approval counts as safely over-restricted until an authorized reviewer grants the scope.

### 14.3 Access-control leak testing

The access evaluator runs a query for a specified principal and checks whether any forbidden source appears. Any match is counted as a leak for that query. It can also show expected accessible sources that were missing; those indicate possible over-blocking or metadata mistakes. This test answers a different question from retrieval precision: a system can return highly relevant text that is still unauthorized, so the two dimensions must be measured separately.

No populated retrieval benchmark or access-leak report was identified in the inspected evaluation folder. The code contains evaluation procedures and sample templates, but this report therefore does not invent precision, recall, F1 or leak-rate results. The README documents 146 backend tests and frontend checking/lint summaries; these are documentation claims, not fresh runs performed for this report.

## 15. How to read the repository's observed outputs

The manifest count of 100 documents and 539 chunks describes the snapshot written in `docs/state/ingestion_manifest.json`. The dry-run migration report independently describes 100 documents and 539 chunks in its migration snapshot. Their matching values are consistent with the same-sized corpus, but they are separate artifacts rather than a guarantee that the live system currently has that exact state.

The audit log includes events such as document classification, quarantine, ingestion, query submission, retrieval, denied retrieval and answer generation. The file combines events from several runs and test scenarios, so the totals are evidence that code paths were exercised, not production traffic, unique-user counts, service-level performance or a controlled experiment. For example, a logged retrieval does not by itself prove that the returned content was correct; a security evaluation needs a reviewed forbidden-source test set.

The migration disposition figure is a chart of counts from a saved dry-run report. It is not an accuracy chart, runtime chart or comparison of model versions. Keeping this distinction prevents an implementation artifact from being mistaken for a measured quality claim.

## 16. Running the system: component-level view

The repository documentation gives this general startup sequence:

1. Install backend dependencies from `requirements.txt` and configure the environment (database URL, sufficiently long JWT secret, and cookie security setting appropriate to deployment).
2. Apply the Alembic schema migration so PostgreSQL tables and role records exist.
3. Create an initial user using the CLI and grant only the administrative permissions needed for setup/review.
4. Start the FastAPI service with Uvicorn.
5. In the frontend project, configure `BACKEND_URL` to point to the backend and start the Next.js development server.
6. Upload or ingest documents; review any `NEEDS_REVIEW` items before expecting employees to search them.
7. Sign in, ask a question and inspect citations; observe operational and audit logs for errors or denied requests.

A working source tree does not guarantee the runtime dependencies, database, model weights, provider credentials or backend/frontend processes are configured on another machine. Deployment-specific values must come from the operator; secrets should not be copied into this report or committed to source control.

## 17. Design strengths and engineering trade-offs

### Strengths

- A central policy function is reused instead of maintaining separate, potentially drifting access rules.
- Authorization is applied before retrieval results reach reranking and generation, then rechecked at important boundaries.
- Unknown ownership and legacy metadata fail closed.
- Role, clearance, administrative permission and organization-wide scope are separate concepts.
- Migration is staged and validated with a backup/recovery path rather than being a one-step destructive rewrite.
- The frontend contract centralizes JSON-to-UI mapping and does not let the client declare its own authorization.
- Evaluation separates relevance quality, classification correctness and access leakage.

### Trade-offs and operational costs

- Running both dense and BM25 search gives complementary recall, but BM25 currently scans the authorized candidate set per request; at larger scale it may need a safely partitioned cache.
- Cross-encoder ranking improves ordering after candidate retrieval but consumes more compute and cannot repair recall misses.
- Quarantine favors confidentiality over uninterrupted access. Review staffing and turnaround are part of the product's operational design.
- Database policy and vector metadata must be kept synchronized; any partial update needs careful failure handling and reconciliation.
- The plaintext extraction sidecar makes debugging easier but expands the set of locations containing sensitive data.
- Stored historical answer text cannot be fully “unlearned” after a user loses access. Citation redaction does not erase facts already present in the answer body; conversation retention controls are therefore important.

## 18. Glossary

| Term | Plain-language meaning |
|---|---|
| API | A defined way for the browser or another client to request backend operations. |
| Background task | Work continued by the backend after the upload request has been accepted. |
| BM25 | A text search ranking method based mainly on matching query words to document words. |
| Clearance | The maximum sensitivity level an employee is permitted to read. |
| Cross-encoder | A model that scores a query and passage together to refine their relevance order. |
| Dense retrieval | Search by closeness of text embeddings, which can match related meaning without exact words. |
| Fail closed | When policy information is missing or uncertain, deny access instead of allowing it. |
| JWT | A signed token used to prove a request has a valid short-lived session credential. |
| Least privilege | Give each account only the roles and actions required for its work. |
| LLM | A large language model used here to refine a query or compose an answer from retrieved context. |
| Manifest | A record of file hashes and ingestion state used to detect new or changed documents. |
| Metadata | Descriptive fields attached to a chunk, such as source, tier, roles and quarantine status. |
| Quarantine | A deny-all holding state used until a reviewer resolves uncertain policy. |
| RRF | Reciprocal Rank Fusion, a way to combine result ordering from different search methods. |
| RAG | Retrieval-Augmented Generation: retrieve source passages first, then generate a grounded response. |
| Reranking | Reordering a candidate list with a more detailed query-passage relevance model. |
| Vector | A numeric representation of text used for semantic similarity search. |


# References

1. RAG_INGESTION repository README and access policy.

1. RAG_INGESTION/docs/architecture_guide.md and ingestion/query modules.

1. RAG_INGESTION/docs/migration_report_dry_run.json and docs/state/ingestion_manifest.json.

1. RAG_INGESTION/policy/access.py, app/main.py, query/pipeline.py and ingestion/pipeline.py.

1. rb-rag_v2_frontend/rb-rag/README.md and frontend source.

1. Major Minor Project Report and Seminar Format (1).pdf, supplied report format.

1. Official project dependencies: FastAPI, Next.js, SQLAlchemy, ChromaDB and sentence-transformers.

# Appendices

## Appendix A. Configuration

Backend instructions document DATABASE_URL, JWT_SECRET, COOKIE_SECURE, Alembic, CLI user creation and Uvicorn. Frontend instructions document BACKEND_URL and the development server. Environment secrets are omitted.

## Appendix B. Test Documentation

The backend README documents a 146-test pytest suite covering policy, classification, migration, auth, users, documents, chat and conditional PostgreSQL integration. The frontend README documents TypeScript checking with zero errors and five existing React compiler lint errors. These are project documentation claims and were not rerun for this report.

## Appendix C. Submission Fields

Replace the editable student and supervisor placeholders on the cover before formal submission. The report follows the supplied section order and Times New Roman sizes, and adds diagrams and evidence tables.
