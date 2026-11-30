"""Compatibility entry point:  uvicorn api:app

The old demo-token API (and its shared mutable `top_k`) is gone; this module just exposes the real,
database-backed application from app/main.py. Requires DATABASE_URL and JWT_SECRET (see README)."""

from app.main import create_app

app = create_app()
