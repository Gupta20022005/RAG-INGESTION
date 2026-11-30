"""Test-set entries name a PRINCIPAL (who is asking), not a token:

    {"query": "...", "principal": {"user_id": "eval-finance", "roles": ["finance"], "clearance": "confidential"}, ...}

The old `auth_token` demo tokens no longer exist. Roles and clearance are explicit, never derived from one another.
"""
from query.auth import User


def load_principal(item: dict) -> User:
    if "auth_token" in item and "principal" not in item:
        raise SystemExit("This test set uses the retired demo tokens ('auth_token'). Replace each with "
                         '"principal": {"user_id": "...", "roles": [...], "clearance": "internal"} (see evaluation/test_set_access.example.json).')
    p = item["principal"]
    return User(user_id=p["user_id"], roles=p["roles"], sensitivity_clearance=p["clearance"], is_active=p.get("is_active", True))
