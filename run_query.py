"""
Ask a question from the command line, as a real, database-backed user.

    export GEMINI_API_KEY=...  DATABASE_URL=postgresql+psycopg://...  JWT_SECRET=...
    TOKEN=$(curl -s localhost:8000/api/auth/login -H 'content-type: application/json' \\
              -d '{"email":"sarah.finance@rbrag.demo","password":"..."}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
    python run_query.py --token "$TOKEN" --q "What is our refund policy?"

The token is the short-lived access JWT. Roles and clearance are loaded from the database; the demo tokens are gone.
"""

import argparse

from logging_setup import setup_logging
from query.auth import AuthenticationError

setup_logging()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--token", required=True, help="Access token from POST /api/auth/login")
    parser.add_argument("--q", required=True, help="The question to ask")
    parser.add_argument("--top-k", type=int, default=5)
    args = parser.parse_args()

    from app.db import make_engine, make_session_factory
    from app.main import _register_legacy_authenticator
    from app.settings import load_settings
    from query.pipeline import QueryPipeline
    settings = load_settings()
    _register_legacy_authenticator(settings, make_session_factory(make_engine(settings.database_url)))

    pipeline = QueryPipeline(top_k=args.top_k)
    try:
        result = pipeline.handle_query(auth_token=args.token, query=args.q)
    except AuthenticationError as e:
        print(f"Auth failed: {e}")
        return
    except PermissionError as e:
        print(f"Permission denied: {e}")
        return

    print(f"\n--- Refined Query ---\n{result.refined_query}")
    print("\n--- Answer ---")
    print(result.answer)
    print("\n--- Sources ---")
    for h in result.source_chunks:
        m = h["metadata"]
        print(f"- {m['source']} (page {m.get('page')}, section {m.get('section')}) [{m['sensitivity_tier']}]")


if __name__ == "__main__":
    main()
