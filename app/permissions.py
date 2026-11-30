"""
Administrative permissions — deliberately SEPARATE from the six document roles.

Document roles decide what an employee may READ. These permissions decide what an employee may
ADMINISTER. Neither implies the other:
  * HR may manage employees, assign clearances up to CONFIDENTIAL, and delete documents, but gains
    no document-reading access from those administrative permissions; an HR employee's document
    scope comes only from the roles explicitly assigned to them;
  * a security administrator may hold NO document role at all and still approve clearances.
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Set

USERS_MANAGE = "users:manage"                          # create / edit / deactivate / reactivate employees, assign roles
CLEARANCE_ASSIGN = "clearance:assign"                  # change an employee's clearance up to CONFIDENTIAL
CLEARANCE_ASSIGN_RESTRICTED = "clearance:assign_restricted"   # elevated approval: grant RESTRICTED
DOCUMENTS_REVIEW = "documents:review"                  # see the review queue; resolve classification reviews; set document policy
DOCUMENTS_APPROVE_ORG_WIDE = "documents:approve_org_wide"     # approve the org-wide ("all") scope
DOCUMENTS_DELETE = "documents:delete"                  # delete any document; HR by default

ALL_PERMISSIONS: FrozenSet[str] = frozenset({
    USERS_MANAGE, CLEARANCE_ASSIGN, CLEARANCE_ASSIGN_RESTRICTED, DOCUMENTS_REVIEW,
    DOCUMENTS_APPROVE_ORG_WIDE, DOCUMENTS_DELETE,
})

# Default administrative duties of a department. HR manages the employee directory, assigns
# clearances up to CONFIDENTIAL, and may delete documents. RESTRICTED clearance, review, and
# document approval remain explicit.
# (These permissions do not grant document access.)
ROLE_DEFAULT_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    "hr": frozenset({USERS_MANAGE, CLEARANCE_ASSIGN, DOCUMENTS_DELETE}),
}


def effective_permissions(roles, explicit) -> Set[str]:
    perms = set(explicit)
    for r in roles:
        perms |= ROLE_DEFAULT_PERMISSIONS.get(r, frozenset())
    return perms & ALL_PERMISSIONS
