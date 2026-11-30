"""Add the documents:delete administrative permission.

Revision ID: 0002
Revises: 0001
"""

from alembic import op


revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

_OLD_PERMISSION_CHECK = (
    "permission IN ('clearance:assign', 'clearance:assign_restricted', "
    "'documents:approve_org_wide', 'documents:review', 'users:manage')"
)
_NEW_PERMISSION_CHECK = (
    "permission IN ('clearance:assign', 'clearance:assign_restricted', "
    "'documents:approve_org_wide', 'documents:delete', 'documents:review', 'users:manage')"
)


def upgrade() -> None:
    op.drop_constraint("ck_user_permissions_valid", "user_permissions", type_="check")
    op.create_check_constraint("ck_user_permissions_valid", "user_permissions", _NEW_PERMISSION_CHECK)


def downgrade() -> None:
    op.drop_constraint("ck_user_permissions_valid", "user_permissions", type_="check")
    op.create_check_constraint("ck_user_permissions_valid", "user_permissions", _OLD_PERMISSION_CHECK)
