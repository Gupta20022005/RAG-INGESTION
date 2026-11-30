# RB-RAG project guide

RB-RAG is a role and clearance aware document question-answering system. It combines a Next.js web app, a FastAPI backend, PostgreSQL for users and authoritative document policy, and ChromaDB for searchable text chunks and embeddings. The retrieval pipeline is RAG: retrieve relevant passages first, then ask a language model to answer from those passages.

## Main pieces

| Component | Responsibility |
| --- | --- |
| `rb-rag/src` | Next.js user interface for login, chat, uploads, documents, review, and user administration. |
| `app/` | FastAPI routes, authentication, authorization dependencies, database models, and services. |
| `ingestion/` | Extracts files to Markdown, chunks and classifies content, embeds chunks, and stores them in ChromaDB. |
| `query/` | Refines user questions, applies authorization filters, retrieves and reranks passages, and generates answers. |
| `policy/access.py` | Shared policy decision logic used to check whether a user may read a document or chunk. |
| PostgreSQL | Source of truth for accounts, roles, permissions, document records, review state, and policy. |
| ChromaDB | Persistent vector collection containing chunk text, embeddings, and a searchable projection of access policy. |
| LLM and embedding providers | Configurable model integrations; the LLM is used for classification fallback, query refinement, and answer generation. |

## System diagram

```mermaid
flowchart LR
    Employee[Employee or reviewer] --> UI[Next.js web app]
    UI -->|HTTPS JSON and file uploads| API[FastAPI API]
    API --> Auth[Authentication and permission checks]
    Auth <--> PG[(PostgreSQL<br/>users, sessions, roles, document policy)]
    API --> Upload[Upload and document services]
    Upload --> Ingest[Ingestion pipeline]
    Ingest --> Extract[Markdown extraction]
    Extract --> Chunk[Chunking and classification]
    Chunk --> Embed[Embedding model]
    Embed --> Chroma[(ChromaDB<br/>text, vectors, policy metadata)]
    API --> Chat[Chat service]
    Chat --> Query[Authorized query and retrieval pipeline]
    Query --> Chroma
    Query --> LLM[LLM provider]
    Chat --> PG
    Query --> Audit[Application and audit logs]
    Upload --> Audit
```

## How a document gets into search

There are two entry paths. An employee can upload through the API, where the file is validated and queued as a background task. The original offline pipeline can also scan the configured source directory when invoked directly or through its watcher. Both paths call `IngestionPipeline` and write chunks to the same vector store. The filesystem path uses a SHA-256 manifest to skip unchanged files.

```mermaid
flowchart TD
    Start{Document entry path}
    Start -->|Web upload| Validate[Check extension, size, and file content]
    Validate --> Record[Create DB record and default deny-all policy]
    Record --> Background[Background processing task]
    Start -->|Source directory or watcher| Manifest[Compare file hashes with manifest]
    Manifest -->|Unchanged| Skip[Skip file]
    Manifest -->|New or changed| Pipeline[IngestionPipeline]
    Background --> Pipeline
    Pipeline --> Extract[Extract to Markdown<br/>preserve tables]
    Extract --> Save[Save inspectable Markdown copy]
    Save --> Chunk[Recursive chunks<br/>about 500 tokens, 50 overlap]
    Chunk --> Classify[Classify document once<br/>rules first, LLM fallback]
    Classify --> ValidatePolicy{Policy is safe and clear?}
    ValidatePolicy -->|No or uncertain| Quarantine[Quarantine / needs review<br/>deny-all]
    ValidatePolicy -->|Yes| ChunkPolicy[Copy policy to chunks<br/>tighten sensitive chunks if needed]
    Quarantine --> Embed[Embed chunk text]
    ChunkPolicy --> Embed
    Embed --> Index[Upsert text, vectors, metadata into ChromaDB]
    Index --> Status{Any review needed?}
    Status -->|Yes| NeedsReview[NEEDS_REVIEW]
    Status -->|No| Complete[COMPLETED]
    Index --> Cleanup[Remove stale chunks after successful upsert]
```

The six employee roles are `finance`, `hr`, `legal`, `engineering`, `sales`, and `executive`. Sensitivity is a separate clearance dimension (`public < internal < confidential < restricted`). A document's `all` scope is not an employee role and is only effective when explicitly declared, approved by a user with the right permission, and at public or internal sensitivity. An uncertain classification is sent for review; the uploader's own roles are only a review hint and do not grant access.

## How a chat question is answered

```mermaid
sequenceDiagram
    actor User
    participant UI as Next.js UI
    participant API as FastAPI / chat service
    participant DB as PostgreSQL
    participant Q as QueryPipeline
    participant Model as LLM provider
    participant V as ChromaDB
    User->>UI: Ask a question
    UI->>API: POST /api/chat with access token
    API->>DB: Resolve current user, roles, clearance, and permissions
    API->>Q: Pass authenticated principal and question
    Q->>Model: Optionally refine question for search
    Q->>Q: Build filter: current policy version AND role match AND clearance AND not quarantined
    par Dense retrieval
        Q->>V: Similarity search with access filter
    and Lexical retrieval
        Q->>V: Fetch authorized chunks; rank with BM25
    end
    Q->>Q: Fuse rankings (RRF); re-check authorization
    Q->>Q: Cross-encoder reranks authorized shortlist; re-check again
    Q->>Model: Generate answer from authorized passages only
    Model-->>Q: Answer
    Q-->>API: Answer and source chunks
    API->>DB: Store conversation and audit event
    API-->>UI: Answer and citations
    UI-->>User: Display answer and sources
```

The access rule is effectively `explicit role match AND clearance allows the sensitivity AND not quarantined`. ChromaDB applies the filter during candidate selection, so unauthorized chunks do not enter either dense or BM25 retrieval. The backend also re-evaluates policy before reranking and before constructing the LLM context. If hybrid retrieval is unavailable, the code can fall back to dense-only retrieval. If answer generation fails after retries, it returns authorized excerpts with a degraded indicator.

## Login and session flow

Passwords are stored as Argon2id hashes. A short-lived access JWT identifies the session but does not embed roles or clearance; the backend reads current authorization data from PostgreSQL on each request. Refresh tokens are opaque, stored as hashes, rotated on use, and protected in an HttpOnly cookie. Reusing a rotated refresh token revokes that login's token family.

## Important boundaries

- PostgreSQL is authoritative. Chroma metadata is a query-time policy projection; reviewer changes update the projection as well.
- New uploads are deny-all while processing. Automatic classification can make a safe result searchable; ambiguous results wait for review.
- The answer uses only retrieved authorized chunks, but stored historical answer text cannot be mathematically undone if access is later revoked. Citation details are rechecked and redacted when conversations are read.
- `data/extracted_markdown/` is an inspectable plaintext extraction copy; its filesystem access must be managed separately.

## Where to read the implementation

- API assembly and shared components: `app/main.py`
- Upload route and processing: `app/routers/documents.py`, `app/services/document_service.py`
- Ingestion steps: `ingestion/pipeline.py`, `ingestion/markdown_extract.py`, `ingestion/chunker.py`, `ingestion/classify.py`, `ingestion/metadata.py`
- Authorization filter and policy: `query/access_control.py`, `policy/access.py`
- Retrieval and answer generation: `query/pipeline.py`, `query/hybrid_retrieval.py`, `query/reranker.py`
- Chat persistence: `app/services/chat_service.py`
- Frontend API client: `rb-rag/src/lib/api-client.ts`
