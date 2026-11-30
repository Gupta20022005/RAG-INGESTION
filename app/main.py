"""FastAPI application factory.

Heavy components (embedder, ChromaDB, cross-encoder) are created lazily and shared, so the app starts
fast and tests inject fakes. Authentication is DB-backed; the legacy `query.auth.authenticate_user`
hook is wired to the same service (no demo tokens exist anywhere).
"""

from __future__ import annotations

import threading
import uuid
from typing import Callable, Optional

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.db import make_engine, make_session_factory
from app.errors import ApiError, install_error_handlers
from app.routers import auth, chat, documents, reviews, users
from app.settings import Settings, load_settings


def _lazy(factory: Callable):
    lock, box = threading.Lock(), []

    def get():
        if not box:
            with lock:
                if not box:
                    box.append(factory())
        return box[0]
    return get


def create_app(settings: Optional[Settings] = None, session_factory=None, *, vector_store_factory=None,
               ingestion_factory=None, query_pipeline_factory=None) -> FastAPI:
    settings = settings or load_settings()
    if session_factory is None:
        session_factory = make_session_factory(make_engine(settings.database_url))

    app = FastAPI(title="RB-RAG API", version="2.0.0", docs_url=None if settings.is_production else "/docs",
                  redoc_url=None, openapi_url=None if settings.is_production else "/openapi.json")
    app.state.settings, app.state.session_factory = settings, session_factory

    get_vs = _lazy(vector_store_factory or _default_vector_store)
    get_embedder = _lazy(_default_embedder)
    app.state.vector_store = get_vs
    app.state.ingestion_factory = ingestion_factory or _lazy(lambda: _default_ingestion(get_vs(), get_embedder()))
    app.state.query_pipeline = query_pipeline_factory or _lazy(lambda: _default_query(get_vs(), get_embedder()))

    install_error_handlers(app)

    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,
                           allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type", "X-Requested-With"])

    @app.middleware("http")
    async def _hardening(request: Request, call_next):
        request.state.request_id = uuid.uuid4().hex
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    for r in (auth.router, users.router, documents.router, reviews.router, chat.router):
        app.include_router(r)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz():
        with session_factory() as s:
            s.execute(text("select 1"))
        return {"status": "ready"}

    _register_legacy_authenticator(settings, session_factory)
    return app


def _register_legacy_authenticator(settings: Settings, session_factory) -> None:
    from query.auth import AuthenticationError, set_authenticator
    from app.services.auth_service import authenticate_access_token

    def authenticate(token: str):
        with session_factory() as s:
            try:
                return authenticate_access_token(s, settings, token).principal
            except ApiError as e:
                raise AuthenticationError(e.message)
    set_authenticator(authenticate)


def _default_vector_store():
    from ingestion.vector_store import VectorStore
    return VectorStore()


def _default_embedder():
    from ingestion.embedder import get_default_embedder
    return get_default_embedder()


def _default_ingestion(vs, embedder):
    from ingestion.pipeline import IngestionPipeline
    return IngestionPipeline(embedder=embedder, vector_store=vs)


def _default_query(vs, embedder):
    from query.pipeline import QueryPipeline
    return QueryPipeline(embedder=embedder, vector_store=vs)


def app_factory() -> FastAPI:          # uvicorn app.main:app_factory --factory
    return create_app()
