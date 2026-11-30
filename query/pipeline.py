"""
Query pipeline (online) — executes on every user request:

    User Query -> LLM Query Refinement -> Embedding Model
    -> Access-Filtered Hybrid Retrieval (dense + BM25 + RRF)
    -> Cross-Encoder Reranking -> LLM -> Generated Answer

Authentication and role verification still gate the request before any of
this runs, and the user's access level is folded into the similarity search
as a metadata filter — so "Cosine Similarity Search" here means "cosine
similarity search restricted to chunks this user is authorized to see."
"""

from __future__ import annotations
import logging
import time
from dataclasses import dataclass
from typing import List, Dict, Optional, Tuple

from query.auth import authenticate_user, verify_role, User, AuthenticationError
from policy.access import partition_authorized
from query.access_control import build_access_filter
from query.llm_providers import generate_with_retry, get_llm_provider, BaseLLMProvider, LLMError
from query.hybrid_retrieval import hybrid_retrieve
from query.reranker import rerank as cross_encoder_rerank
from ingestion.embedder import BaseEmbedder, get_default_embedder
from ingestion.vector_store import VectorStore
from logging_setup import setup_logging, get_audit_logger
from config import ENABLE_HYBRID_RETRIEVAL, RERANK_SHORTLIST_SIZE, MAX_TOP_K

setup_logging()
logger = logging.getLogger("query.pipeline")
audit = get_audit_logger()

QUERY_REFINEMENT_PROMPT = (
    "Rewrite the user's question into a clear, specific search query optimized "
    "for retrieving relevant passages from a document collection. Expand "
    "ambiguous terms, resolve pronouns, and make it self-contained. "
    "Return ONLY the rewritten query text, with no explanation or quotes.\n\n"
    "User question: {query}"
)


@dataclass
class RetrievalResult:
    user: User
    refined_query: str
    hits: List[Dict]


@dataclass
class QueryResult:
    answer: str
    source_chunks: List[Dict]
    refined_query: str
    degraded: bool = False  # True if we fell back to a non-LLM answer


class QueryPipeline:
    def __init__(
        self,
        embedder: Optional[BaseEmbedder] = None,
        vector_store: Optional[VectorStore] = None,
        top_k: int = 5,
        llm_provider: Optional[BaseLLMProvider] = None,
        llm_max_retries: int = 4,
        embed_retries: int = 2,
        retrieval_retries: int = 2,
        enable_query_refinement: bool = True,
        enable_hybrid_retrieval: bool = ENABLE_HYBRID_RETRIEVAL,
        rerank_shortlist_size: int = RERANK_SHORTLIST_SIZE,
    ):
        self.embedder = embedder or get_default_embedder()
        self.vector_store = vector_store or VectorStore()
        self.top_k = top_k
        # Resolved from config.LLM_PROVIDER (env var LLM_PROVIDER=gemini|ollama)
        # unless a specific provider instance is passed in. Every call site
        # below (_refine_query, _call_llm) just calls generate_with_retry(...,
        # self.llm_provider) — switching providers never touches this code.
        self.llm_provider = llm_provider or get_llm_provider()
        self.llm_max_retries = llm_max_retries
        self.embed_retries = embed_retries
        self.retrieval_retries = retrieval_retries
        self.enable_query_refinement = enable_query_refinement
        self.enable_hybrid_retrieval = enable_hybrid_retrieval
        self.rerank_shortlist_size = rerank_shortlist_size

    def retrieve(self, auth_token: str, query: str, required_roles: Optional[List[str]] = None) -> RetrievalResult:
        """Token entry point: authenticate via the registered DB-backed authenticator, then
        delegate to retrieve_for_user. The API layer calls retrieve_for_user directly with the
        principal it already resolved from the database."""
        try:
            user = authenticate_user(auth_token)  # raises AuthenticationError if invalid
        except AuthenticationError:
            audit.log("auth_failed", auth_token_prefix=auth_token[:4] if isinstance(auth_token, str) else "")
            raise
        audit.log("auth_success", user_id=user.user_id, roles=list(user.roles), clearance=user.sensitivity_clearance)
        return self.retrieve_for_user(user, query, required_roles)

    def retrieve_for_user(self, user: User, query: str, required_roles: Optional[List[str]] = None,
                          top_k: Optional[int] = None) -> RetrievalResult:
        """
        Runs retrieval for an ALREADY-AUTHENTICATED principal (roles/clearance resolved from the
        database by the caller): role gate -> query refinement -> embed -> access-filtered hybrid
        retrieval -> authorization re-check -> rerank -> authorization re-check.

        A principal that is inactive or has no valid role retrieves nothing, and does not even
        reach the embedder or the LLM. `top_k` is per-request (never stored on the shared
        pipeline) and capped at MAX_TOP_K.
        """
        if not user.is_active:
            audit.log("role_verification_failed", user_id=user.user_id, reason="inactive")
            raise PermissionError(f"User {user.user_id} is not active.")
        if not verify_role(user, required_roles):
            audit.log("role_verification_failed", user_id=user.user_id, roles=list(user.roles), required_roles=required_roles)
            raise PermissionError(f"User {user.user_id} lacks required role(s): {required_roles}")
        audit.log("role_verification_passed", user_id=user.user_id, required_roles=required_roles)
        audit.log("query_submitted", user_id=user.user_id, query=query)

        if not user.can_retrieve:
            audit.log("retrieval_denied", user_id=user.user_id, reason="principal has no valid role")
            return RetrievalResult(user=user, refined_query=query, hits=[])

        k = min(max(1, top_k or self.top_k), MAX_TOP_K)

        refined_query = self._refine_query(query)
        if refined_query != query:
            audit.log("query_refined", user_id=user.user_id, original_query=query, refined_query=refined_query)
        query_embedding = self._embed_with_retry(refined_query)

        where_filter = build_access_filter(user)  # conjunctive role + clearance + not-quarantined predicate
        hits, retrieval_mode = self._retrieve_with_fallback(user, query_embedding, refined_query, where_filter, k)
        hits = self._authorize_hits(user, hits, stage="final")
        audit.log(
            "retrieval",
            user_id=user.user_id,
            retrieval_mode=retrieval_mode,
            chunk_count=len(hits),
            sources=[h["metadata"]["source"] for h in hits],
            doc_ids=[h["metadata"]["doc_id"] for h in hits],
            scores=[
                round(h["rerank_score"], 4) if h.get("rerank_score") is not None
                else round(h["similarity"], 4) if h.get("similarity") is not None
                else None
                for h in hits
            ],
        )
        return RetrievalResult(user=user, refined_query=refined_query, hits=hits)

    def handle_query(self, auth_token: str, query: str, required_roles: Optional[List[str]] = None) -> QueryResult:
        user = authenticate_user(auth_token)
        return self.handle_query_for_user(user, query, required_roles)

    def handle_query_for_user(self, user: User, query: str, required_roles: Optional[List[str]] = None,
                              top_k: Optional[int] = None) -> QueryResult:
        retrieval = self.retrieve_for_user(user, query, required_roles, top_k)
        answer, degraded = self._call_llm(query, retrieval.hits, user)
        audit.log("answer_generated", user_id=user.user_id, degraded=degraded, answer_length=len(answer))
        return QueryResult(answer=answer, source_chunks=retrieval.hits,
                           refined_query=retrieval.refined_query, degraded=degraded)

    # -- Defence in depth: independent re-check of every hit ----------------
    def _authorize_hits(self, user: User, hits: List[Dict], stage: str) -> List[Dict]:
        """The Chroma filter is the PRIMARY control. This re-evaluates the same policy
        (policy.access) on each hit's own metadata, so a filter bug, a stale index, or a
        future code path cannot put an unauthorized chunk in front of the reranker or the LLM.
        Anything dropped here is a security event: it should never happen."""
        allowed, denied = partition_authorized(user, hits)
        if denied:
            logger.error(f"authorization gate '{stage}' dropped {len(denied)} chunk(s) for {user.user_id}")
            audit.log("authorization_violation_detected", stage=stage, user_id=user.user_id,
                      chunk_ids=[h["id"] for h, _ in denied], reasons=[d.reason for _, d in denied])
        return allowed

    # -- LLM Query Refinement ---------------------------------------------
    def _refine_query(self, query: str) -> str:
        """
        Rewrites the raw user query into a more retrieval-friendly form
        before embedding. Falls back to the original query untouched if
        refinement is disabled or the LLM call fails — refinement is an
        enhancement, not a hard dependency for the pipeline to function.
        """
        if not self.enable_query_refinement:
            return query

        prompt = QUERY_REFINEMENT_PROMPT.format(query=query)
        try:
            refined = generate_with_retry(prompt, self.llm_provider, max_retries=self.llm_max_retries)
            refined = refined.strip().strip('"')
            return refined if refined else query
        except LLMError as e:
            logger.warning(f"Query refinement failed, falling back to original query: {e}")
            return query

    # -- Fallback: embedding call -------------------------------------
    def _embed_with_retry(self, query: str) -> List[float]:
        last_error = None
        for attempt in range(self.embed_retries + 1):
            try:
                return self.embedder.embed([query])[0]
            except Exception as e:  # noqa: BLE001
                last_error = e
                if attempt < self.embed_retries:
                    delay = 1.0 * (2 ** attempt)
                    logger.warning(f"Embedding call failed (attempt {attempt + 1}), retrying in {delay:.1f}s: {e}")
                    time.sleep(delay)
        raise RuntimeError(f"Embedding model unavailable after {self.embed_retries + 1} attempts: {last_error}")

    # -- Retrieval: hybrid (dense + BM25 + RRF + cross-encoder), degrading to dense-only --
    def _retrieve_with_fallback(
        self, user: User, query_embedding: List[float], query_text: str, where_filter: Dict, top_k: int
    ) -> Tuple[List[Dict], str]:
        """Returns (hits, retrieval_mode): "hybrid", "hybrid_no_rerank" (cross-encoder
        unavailable), or "dense_only". A missing optional dependency degrades
        retrieval quality; it never fails the query."""
        if self.enable_hybrid_retrieval:
            try:
                fused = hybrid_retrieve(
                    self.vector_store, query_embedding, query_text, where_filter,
                    shortlist_size=self.rerank_shortlist_size,
                )
                fused = self._authorize_hits(user, fused, stage="pre_rerank")   # rerank authorized candidates only
                if not fused:
                    return [], "hybrid"
                try:
                    return self._authorize_hits(user, cross_encoder_rerank(query_text, fused, top_k=top_k),
                                                stage="post_rerank"), "hybrid"
                except ImportError as e:
                    logger.warning(f"Cross-encoder unavailable, returning fused (unreranked) shortlist: {e}")
                    return fused[:top_k], "hybrid_no_rerank"
            except ImportError as e:
                logger.warning(f"Hybrid retrieval dependency unavailable, falling back to dense-only: {e}")
            except Exception as e:  # noqa: BLE001
                logger.warning(f"Hybrid retrieval failed, falling back to dense-only: {e}")

        last_error = None
        for attempt in range(self.retrieval_retries + 1):
            try:
                return self._authorize_hits(user, self.vector_store.query(query_embedding, top_k=top_k, where=where_filter),
                                            stage="dense"), "dense_only"
            except Exception as e:  # noqa: BLE001
                last_error = e
                if attempt < self.retrieval_retries:
                    delay = 1.0 * (2 ** attempt)
                    logger.warning(f"Vector store query failed (attempt {attempt + 1}), retrying in {delay:.1f}s: {e}")
                    time.sleep(delay)
        raise RuntimeError(f"Vector store unavailable after {self.retrieval_retries + 1} attempts: {last_error}")

    # -- LLM call: common interface, retry logic shared across providers --
    def _call_llm(self, query: str, hits: List[Dict], user: User) -> tuple[str, bool]:
        """
        Returns (answer, degraded). `degraded=True` means the LLM provider
        failed after exhausting retries and we fell back to a raw-excerpt
        answer instead of erroring the whole request out.
        """
        # Last gate before anything reaches the model: context is built ONLY from chunks this
        # principal is authorized to read. Access control is enforced here in code, never by a prompt.
        hits = self._authorize_hits(user, hits, stage="pre_llm")
        if not hits:
            return "No documents matched this query at your access level.", False

        context = "\n\n".join(
            f"[Source: {h['metadata']['source']} p.{h['metadata'].get('page')}]\n{h['text']}"
            for h in hits
        )
        prompt = (
            "Answer the user's question using only the context below. "
            "If the context doesn't contain the answer, say so.\n\n"
            f"Context:\n{context}\n\nQuestion: {query}"
        )

        try:
            answer = generate_with_retry(prompt, self.llm_provider, max_retries=self.llm_max_retries)
            return answer, False
        except LLMError as e:
            logger.error(f"[{self.llm_provider.name}] call failed after all retries: {e}")
            # Last-resort fallback: don't fail the request, surface the raw
            # retrieved excerpts so the user still gets something useful.
            excerpt_answer = (
                "The answer-generation model is currently unavailable. Here are "
                "the most relevant source excerpts instead:\n\n" + context[:2000]
            )
            return excerpt_answer, True
