"""
Document-level classification: RULES FIRST, LLM ONLY WHEN NEEDED.

    classify_document(text)  -> roles + tier for the whole document
    validate_chunk(chunk, doc) -> the chunk's final roles + tier

Flow
----
1. Rules: weighted keyword lists decide roles and tier. If they give a clear
   answer that is consistent with the access policy, it is accepted and the
   LLM is never called.
2. LLM fallback: used when no rule matches, only part of the answer is known,
   or the matched roles conflict under the policy.
3. Chunks inherit the document's label. A validation pass may then make an
   individual chunk STRICTER (a salary table inside an internal handbook) —
   never looser.

What a classifier may and may not decide (policy v2)
----------------------------------------------------
* It assigns DEPARTMENTAL roles from evidence. It never assigns "all":
  org-wide scope needs explicit declared metadata AND an authorised approval,
  both passed in by the caller (`declared_scope`, `org_wide_approved`). A
  public-looking title, the PUBLIC tier, or words like "press release" or
  "announcement" are sensitivity hints only; they never establish scope.
* PUBLIC is a sensitivity tier, not a scope. A Finance document may be PUBLIC.
* Nothing here ever assigns Executive as a fallback.

Failure rule (deliberately lopsided): QUARANTINE
------------------------------------------------
Unknown ownership, an unreachable or unsure LLM, an unparseable reply, a role
conflict, an unapproved role combination, or an org-wide request above INTERNAL
all resolve to the same state: deny-all quarantine — no roles, RESTRICTED,
`needs_review`. The classifier's *proposal* (what it would have chosen) is kept
alongside for the human reviewer but is NEVER used for authorisation. Nothing
is silently narrowed, converted, or widened. Over-restriction is visible and
fixable; over-permission is a silent confidentiality breach.
"""

from __future__ import annotations
import json
import logging
import re
from dataclasses import dataclass, field
from itertools import combinations
from typing import Dict, List, Optional

from config import (
    ORGANIZATIONAL_ROLES, ALL_ROLES_PSEUDO_ROLE, SENSITIVITY_TIERS, TIER_RANK,
    APPROVED_ROLE_PAIRS, MAX_TIER_FOR_ALL_ROLES, LLM_MIN_CONFIDENCE,
    RULE_MIN_ROLE_SCORE, RULE_ROLE_RELATIVE_SHARE, RULE_MIN_TIER_SCORE,
    RULE_MAX_ROLES, LLM_MAX_ROLES, LLM_REVIEW_ESCALATE_BELOW,
    RULE_TIER_FLOOR_SCORE, LLM_DEFAULT_CONFIDENCE, PUBLIC_DOC_TYPE_PROPOSES_ORG_WIDE,
    LLM_SAMPLE_HEAD_CHARS, LLM_SAMPLE_TAIL_CHARS, DEFAULT_SENSITIVITY_TIER,
    STATUS_CLASSIFIED, STATUS_NEEDS_REVIEW, STATUS_MANUAL, STATUS_RECLASSIFIED,
)
from ingestion.rules import (
    ROLE_KEYWORDS, TIER_KEYWORDS, SENSITIVE_PATTERNS, SENSITIVE_TERMS,
    keyword_scores, term_hits, PUBLIC_DOC_TYPES, _term_regex, header_tier, HEADER_WEIGHT,
)
from query.llm_providers import generate_with_retry, LLMError, BaseLLMProvider
from logging_setup import get_audit_logger

logger = logging.getLogger("ingestion.classify")
audit = get_audit_logger()

VALID_ROLES = set(ORGANIZATIONAL_ROLES)          # departments only; 'all' is handled as a SCOPE PROPOSAL, never a role

@dataclass
class DocumentClassification:
    roles: List[str]                 # LIVE departmental roles. [] when quarantined or org-wide.
    tier: str                        # LIVE tier. RESTRICTED whenever quarantined.
    method: str                      # "rules" | "llm" | "failsafe" | "manual" | "default" | "legacy_migration"
    confidence: Optional[float]      # LLM's confidence; None when rules decided
    reason: str
    needs_review: bool               # True <=> quarantined (deny-all until a reviewer resolves it)
    rule_status: str = ""
    # --- org-wide scope (never inferred; needs explicit declaration + approval) ---
    scope_all: bool = False
    org_wide_approved: bool = False
    # --- what the classifier WOULD have chosen: for the reviewer only, never for authorisation ---
    proposed_roles: List[str] = field(default_factory=list)
    proposed_scope_all: bool = False
    proposed_tier: Optional[str] = None

    @property
    def quarantined(self) -> bool:
        return self.needs_review

    @property
    def status(self) -> str:
        if self.needs_review:
            return STATUS_NEEDS_REVIEW
        if self.method == "manual":
            return STATUS_MANUAL
        if self.method == "legacy_migration":
            return STATUS_RECLASSIFIED
        return STATUS_CLASSIFIED


@dataclass
class ChunkClassification:
    roles: List[str]
    tier: str
    overridden: bool
    reasons: List[str] = field(default_factory=list)
    scope_all: bool = False
    quarantined: bool = False


@dataclass
class _RuleResult:
    status: str                      # clear | no_match | partial | conflict
    roles: List[str]
    tier: Optional[str]
    top_role: Optional[str]
    role_scores: Dict[str, float]
    tier_scores: Dict[str, float]


def _escalate(tier: str) -> str:
    return SENSITIVITY_TIERS[min(TIER_RANK[tier] + 1, len(SENSITIVITY_TIERS) - 1)]


def _max_tier(a: str, b: str) -> str:
    return a if TIER_RANK[a] >= TIER_RANK[b] else b


def _compatible(roles: List[str]) -> bool:
    return all(frozenset(p) in APPROVED_ROLE_PAIRS for p in combinations(roles, 2))


# ---------------------------------------------------------------------------
# 1. Rules
# ---------------------------------------------------------------------------
def _rule_classify(text: str, source_name: str) -> _RuleResult:
    haystack = f"{source_name.replace('_', ' ')}\n{text}"  # underscores are \\w, so they would hide every word in the file name from \\b matching
    role_scores = keyword_scores(haystack, ROLE_KEYWORDS)
    # "Confidential Information" is a defined term in NDAs and similar agreements, not a sensitivity marking.
    tier_scores = keyword_scores(re.sub(r"confidential information", " ", haystack, flags=re.I), TIER_KEYWORDS)
    banner = header_tier(text)
    if banner:
        tier_scores[banner] += HEADER_WEIGHT

    top_role, top_score = max(role_scores.items(), key=lambda kv: kv[1])
    roles = []
    if top_score >= RULE_MIN_ROLE_SCORE:
        roles = [r for r, sc in role_scores.items()
                 if sc >= RULE_MIN_ROLE_SCORE and sc >= RULE_ROLE_RELATIVE_SHARE * top_score]
        roles.sort(key=lambda r: -role_scores[r])

    # The MOST restrictive tier that clears the bar wins: a document that says
    # both "press release" and "confidential" is confidential.
    tier = next((t for t in reversed(SENSITIVITY_TIERS) if tier_scores[t] >= RULE_MIN_TIER_SCORE), None)

    # A public-type document (notice, press release, shareholder letter) that also mentions a sensitive
    # word once or twice is ambiguous: weak higher-tier evidence must not win by default. Let the LLM decide.
    # Strong evidence (>= RULE_TIER_FLOOR_SCORE) is still accepted by the rules directly.
    if (tier not in (None, "public") and tier_scores["public"] >= RULE_MIN_TIER_SCORE
            and tier_scores[tier] < RULE_TIER_FLOOR_SCORE):
        return _RuleResult("conflict", roles, tier, roles[0] if roles else None, role_scores, tier_scores)
    # NOTE: no departmental role + PUBLIC tier used to resolve to the org-wide "all" scope here. That
    # inferred scope from sensitivity, which policy v2 forbids. It is now just "partial": the owner is
    # unknown, so the document goes to the LLM and, failing that, to quarantine.
    if not roles and tier is None:
        return _RuleResult("no_match", [], None, None, role_scores, tier_scores)
    if not roles or tier is None:
        return _RuleResult("partial", roles, tier, roles[0] if roles else None, role_scores, tier_scores)
    if len(roles) > RULE_MAX_ROLES or not _compatible(roles):   # too broad / not an approved mix -> LLM
        return _RuleResult("conflict", roles, tier, roles[0], role_scores, tier_scores)
    return _RuleResult("clear", roles, tier, roles[0], role_scores, tier_scores)


# ---------------------------------------------------------------------------
# 2. LLM fallback
# ---------------------------------------------------------------------------
_LLM_PROMPT = """You are classifying a document for a role-based access-control system.
Over-labelling is a bug: every extra role exposes the document to more people.

ROLES. Pick the ONE primary owning department first. Add a second role ONLY if the document is
substantially about both. Never return more than {max_roles} roles. Roles: {roles}
- finance: accounting, budgets, payroll, financial reporting, investor/unitholder results
- hr: hiring, compensation, performance, employee relations, leave and policies for staff
- legal: contracts and agreements, risk registers, litigation, compliance, regulatory, IP
- engineering: ONLY technical specifications, software/system architecture, product design.
  NOT logistics, operations, contracts, risk or supply chain.
- sales: customers, quotes, proposals, pipeline, pricing, discounts, renewals
- executive: board, strategy, M&A, restructuring, leadership decisions, enterprise risk
Logistics, supply-chain and operations material has no role of its own: choose the owner of the
decision (legal for agreements, executive for strategy or risk, finance for cost).
Mentioning a topic in passing does NOT make a role relevant. Judge what the document IS, not
every word it contains.
NEVER answer "all" and never invent a role. Whether a document is available company-wide is NOT
your decision: it is made by a human approver. If no single department clearly owns the document,
return an EMPTY roles list and set needs_review to true.

TIERS, least to most sensitive: {tiers}
- public: written for external audiences (press releases, brochures, published notices, public filings)
- internal: routine company work not meant for outsiders (SOPs, reports, internal memos, plans)
- confidential: agreements, renewals and proposals with a named counterparty, customer-specific
  pricing, non-public financials, personnel data
- restricted: M&A or divestiture plans, legal strategy, board executive sessions, credentials
The tier describes sensitivity only. A department-owned document may be public. Choose the tier the
content itself justifies. A "Confidential" footer or boilerplate alone does not raise a tier, but do
not go below the descriptions above.

Keyword rules found (a weak hint, may be wrong): {rule_hint}

Respond with ONLY a JSON object, no other text:
{{"roles": ["..."], "tier": "...", "confidence": 0.0-1.0, "reason": "one short sentence", "needs_review": true or false}}

Set needs_review to true ONLY if you genuinely cannot decide between roles or tiers.

Document: {source}
---
{sample}
"""


def _sample(text: str) -> str:
    if len(text) <= LLM_SAMPLE_HEAD_CHARS + LLM_SAMPLE_TAIL_CHARS:
        return text
    return text[:LLM_SAMPLE_HEAD_CHARS] + "\n[...]\n" + text[-LLM_SAMPLE_TAIL_CHARS:]


def _parse_llm(response: str) -> Optional[dict]:
    """Returns a validated dict, or None if the reply isn't usable.

    `roles` may legitimately be EMPTY ("no department clearly owns this"). A reply
    that names "all" is kept as a scope *proposal* (`proposes_all`) — it is never
    treated as a role and can never become live without a human approval.
    """
    m = re.search(r"\{.*\}", response, re.DOTALL)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
        raw_roles = data.get("roles", [])
        if not isinstance(raw_roles, list):
            return None
        roles = [str(r).lower().strip() for r in raw_roles]
        proposes_all = ALL_ROLES_PSEUDO_ROLE in roles
        roles = [r for r in roles if r != ALL_ROLES_PSEUDO_ROLE]
        tier = str(data.get("tier", "")).lower().strip()
        if any(r not in VALID_ROLES for r in roles) or tier not in TIER_RANK:
            return None
        conf = data.get("confidence")
        conf = max(0.0, min(1.0, float(conf))) if conf is not None else LLM_DEFAULT_CONFIDENCE
        return {
            "roles": list(dict.fromkeys(roles)),
            "proposes_all": proposes_all,
            "tier": tier,
            "confidence": conf,
            "reason": str(data.get("reason", ""))[:300],
            "needs_review": bool(data.get("needs_review", False)),
        }
    except (ValueError, TypeError, AttributeError):
        return None


def _llm_classify(text: str, source_name: str, rule: _RuleResult, provider: BaseLLMProvider) -> Optional[dict]:
    hint = (f"status={rule.status}, roles={rule.roles or 'none'}, tier={rule.tier or 'none'}")
    prompt = _LLM_PROMPT.format(
        roles=", ".join(ORGANIZATIONAL_ROLES), max_roles=LLM_MAX_ROLES, tiers=", ".join(SENSITIVITY_TIERS),
        rule_hint=hint, source=source_name, sample=_sample(text),
    )
    try:
        raw = generate_with_retry(prompt, provider, max_retries=2)
        parsed = _parse_llm(raw)
        if parsed is None:
            logger.warning(f"{source_name}: LLM reply unusable (bad JSON, unknown role/tier): {str(raw)[:300]!r}")
        return parsed
    except LLMError as e:
        logger.warning(f"LLM fallback unavailable: {e}")
    except Exception as e:  # noqa: BLE001 - a bug here must not fail ingestion
        logger.warning(f"LLM fallback error: {e}")
    return None


# ---------------------------------------------------------------------------
# Policy + quarantine
# ---------------------------------------------------------------------------
def _policy_problems(roles: List[str], tier: str) -> List[str]:
    """Reasons a proposed DEPARTMENTAL assignment may not go live. Pure check — it never
    edits `roles` (the old implementation silently dropped 'all', swapped in 'executive'
    above INTERNAL, or narrowed an unapproved combination to its first role)."""
    problems = []
    if ALL_ROLES_PSEUDO_ROLE in roles:
        problems.append('"all" is a document scope, not a role, and needs explicit approval')
    depts = [r for r in roles if r != ALL_ROLES_PSEUDO_ROLE]
    if not depts:
        problems.append("no department owner identified")
    if not _compatible(depts):
        problems.append(f"roles {depts} are not a policy-approved combination")
    return problems


def _quarantine(why: str, *, method: str, rule: Optional[_RuleResult] = None,
                confidence: Optional[float] = None, proposed_roles=(), proposed_scope_all: bool = False,
                proposed_tier: Optional[str] = None) -> DocumentClassification:
    """Deny-all: NO roles, RESTRICTED, needs_review. The proposal rides along for the reviewer only.
    Unknown sensitivity stays RESTRICTED; a proposed tier is advisory."""
    return DocumentClassification(
        roles=[], tier=DEFAULT_SENSITIVITY_TIER, method=method, confidence=confidence,
        reason=f"quarantined: {why}", needs_review=True,
        rule_status=rule.status if rule else "",
        scope_all=False, org_wide_approved=False,
        proposed_roles=list(dict.fromkeys(proposed_roles)),
        proposed_scope_all=proposed_scope_all,
        proposed_tier=proposed_tier if proposed_tier in TIER_RANK else None,
    )


def _failsafe(rule: _RuleResult, why: str, *, proposes_all: bool = False) -> DocumentClassification:
    """Nothing reliable is available (LLM down / unusable). Ownership unknown => quarantine.
    Never Executive, never a narrowed guess, never "all"."""
    return _quarantine(why, method="failsafe", rule=rule, proposed_roles=rule.roles,
                       proposed_scope_all=proposes_all, proposed_tier=rule.tier)


def _is_public_document(text: str, source_name: str, rule: _RuleResult) -> bool:
    """A press release / brochure / AGM notice / shareholder letter, with NO sensitive keyword evidence.
    Used ONLY to attach an org-wide *proposal* for a reviewer — it never grants scope."""
    opening = f"{source_name.replace('_', ' ')}\n{text[:600]}".lower()
    if not any(_term_regex(t).search(opening) for t in PUBLIC_DOC_TYPES):
        return False
    ts = rule.tier_scores
    return (ts.get("restricted", 0) == 0 and ts.get("confidential", 0) < RULE_TIER_FLOOR_SCORE
            and ts.get("internal", 0) < RULE_MIN_TIER_SCORE)


def _tier_floor(rule: _RuleResult) -> Optional[str]:
    return next((t for t in reversed(SENSITIVITY_TIERS) if rule.tier_scores.get(t, 0) >= RULE_TIER_FLOOR_SCORE), None)


def _classify_declared_org_wide(text, source_name, rule, provider, org_wide_approved, public_hint) -> DocumentClassification:
    """Explicit org-wide declaration (upload metadata or administrator). Only the TIER is
    classified here; departments are irrelevant to an org-wide scope. It goes live only when
    (a) tier <= INTERNAL and (b) an authorised approver signed off. Otherwise it is quarantined
    — never converted to Executive, never widened, never narrowed."""
    tier, method, conf = rule.tier, "rules", None
    if tier is None:
        llm = _llm_classify(text, source_name, rule, provider)
        if llm is not None and llm["confidence"] >= LLM_MIN_CONFIDENCE:
            tier, method, conf = llm["tier"], "llm", llm["confidence"]
    floor = _tier_floor(rule)
    if tier is not None and floor and TIER_RANK[floor] > TIER_RANK[tier]:
        tier = floor
    if tier is None:
        return _quarantine("org-wide scope declared but the sensitivity could not be established (defaults to RESTRICTED)",
                           method="failsafe", rule=rule, proposed_scope_all=True)
    if TIER_RANK[tier] > TIER_RANK[MAX_TIER_FOR_ALL_ROLES]:
        return _quarantine(f'org-wide scope requested but content is {tier}; "all" is not permitted above '
                           f"{MAX_TIER_FOR_ALL_ROLES}. Not converted, not widened — manual review required",
                           method=method, rule=rule, confidence=conf, proposed_scope_all=True, proposed_tier=tier)
    if not org_wide_approved:
        return _quarantine("org-wide scope declared but not approved by an authorised approver",
                           method=method, rule=rule, confidence=conf, proposed_scope_all=True, proposed_tier=tier)
    return DocumentClassification(
        roles=[], tier=tier, method=method, confidence=conf,
        reason=f"explicit org-wide scope, approved; tier={tier} classified by {method}",
        needs_review=False, rule_status=rule.status, scope_all=True, org_wide_approved=True)


def classify_document(text: str, source_name: str, llm_provider: BaseLLMProvider, doc_id: str = "",
                      *, declared_scope: Optional[str] = None, org_wide_approved: bool = False,
                      ) -> DocumentClassification:
    """`declared_scope="all"` + `org_wide_approved=True` are the ONLY ways to get an org-wide result,
    and the caller (the service layer) may pass approved=True only after verifying the principal's
    permission. The classifier itself never decides scope."""
    rule = _rule_classify(text, source_name)
    public_hint = PUBLIC_DOC_TYPE_PROPOSES_ORG_WIDE and _is_public_document(text, source_name, rule)

    if declared_scope is not None and declared_scope != ALL_ROLES_PSEUDO_ROLE:
        raise ValueError(f"declared_scope must be None or {ALL_ROLES_PSEUDO_ROLE!r}, got {declared_scope!r}")

    if declared_scope == ALL_ROLES_PSEUDO_ROLE:
        doc = _classify_declared_org_wide(text, source_name, rule, llm_provider, org_wide_approved, public_hint)
    elif rule.status == "clear":
        problems = _policy_problems(rule.roles, rule.tier)
        if problems:
            doc = _quarantine("; ".join(problems), method="rules", rule=rule,
                              proposed_roles=rule.roles, proposed_tier=rule.tier)
        else:
            doc = DocumentClassification(
                rule.roles, rule.tier, "rules", None,
                f"rules matched roles={rule.roles} (scores " +
                ", ".join(f"{r}={rule.role_scores.get(r, 0):.0f}" for r in rule.roles) + f"), tier={rule.tier}",
                False, rule.status)
    else:
        doc = _classify_with_llm(text, source_name, rule, llm_provider, public_hint)

    audit.log("document_classified", doc_id=doc_id, source=source_name, method=doc.method,
              roles=doc.roles, tier=doc.tier, scope_all=doc.scope_all, rule_status=doc.rule_status,
              confidence=doc.confidence, quarantined=doc.needs_review, proposed_roles=doc.proposed_roles,
              proposed_scope_all=doc.proposed_scope_all, proposed_tier=doc.proposed_tier, reason=doc.reason)
    if doc.needs_review:
        audit.log("document_quarantined", doc_id=doc_id, source=source_name, reason=doc.reason,
                  proposed_roles=doc.proposed_roles, proposed_scope_all=doc.proposed_scope_all)
        logger.info(f"{source_name}: QUARANTINED pending review ({doc.reason})")
    return doc


def _classify_with_llm(text, source_name, rule, provider, public_hint) -> DocumentClassification:
    llm = _llm_classify(text, source_name, rule, provider)
    if llm is None:
        return _failsafe(rule, "LLM fallback unavailable or unusable and rules were not conclusive",
                         proposes_all=public_hint)

    roles, tier, conf = llm["roles"], llm["tier"], llm["confidence"]
    proposes_all = llm["proposes_all"] or public_hint
    floor = _tier_floor(rule)
    notes: List[str] = []
    # Strong keyword evidence (e.g. "acquisition", "divestiture") is a floor the LLM cannot undercut.
    if floor and TIER_RANK[floor] > TIER_RANK[tier]:
        notes.append(f"keyword evidence floors tier at {floor}")
        tier = floor
    # needs_review alone is not enough: models set it liberally. Treat as unsure only when confidence is
    # actually low (LLM_REVIEW_ESCALATE_BELOW is the documented threshold for an LLM-raised review flag).
    unsure = (conf < LLM_MIN_CONFIDENCE or (llm["needs_review"] and conf < LLM_REVIEW_ESCALATE_BELOW))
    proposed_tier = _escalate(tier) if unsure else tier
    reason = (llm["reason"] or "no reason given") + (f" [policy: {'; '.join(notes)}]" if notes else "")

    def quarantine(why: str) -> DocumentClassification:
        return _quarantine(f"{why} | LLM said: {reason}", method="llm", rule=rule, confidence=conf,
                           proposed_roles=roles, proposed_scope_all=proposes_all, proposed_tier=proposed_tier)

    if llm["proposes_all"]:
        return quarantine('LLM proposed an org-wide ("all") scope, which only an authorised approver may grant')
    if not roles:
        return quarantine("no single department clearly owns this document")
    if len(roles) > LLM_MAX_ROLES:
        return quarantine(f"{len(roles)} roles proposed (limit {LLM_MAX_ROLES}); not truncating silently")
    problems = _policy_problems(roles, tier)
    if problems:
        return quarantine("; ".join(problems))
    if unsure:
        return quarantine(f"classification unsure (confidence {conf:.2f})")
    # Require the LLM's primary role to meet the same minimum evidence threshold
    # used by the rules. If it does not, do not guess a department: return no
    # live roles and send the document for review.
    best_role, best_score = max(rule.role_scores.items(), key=lambda kv: kv[1])
    primary_score = rule.role_scores.get(roles[0], 0)
    if primary_score < RULE_MIN_ROLE_SCORE:
        detail = (f"rules suggest '{best_role}' (score {best_score:.0f})" if best_score else "rules found no department evidence")
        return quarantine(
            f"LLM role '{roles[0]}' did not meet the minimum evidence threshold "
            f"({primary_score:.0f} < {RULE_MIN_ROLE_SCORE}); {detail}"
        )
    return DocumentClassification(roles, tier, "llm", conf, reason, False, rule.status)


# ---------------------------------------------------------------------------
# 3. Chunk-level validation: inherit, then tighten only
# ---------------------------------------------------------------------------
def validate_chunk(chunk_text: str, doc: DocumentClassification) -> ChunkClassification:
    """Chunks inherit the document's scope and tier. If the chunk itself contains sensitive
    content demanding more, it is made stricter. This can raise the tier, narrow a multi-role
    audience to the roles the chunk is about, or QUARANTINE the chunk; it can never lower the
    tier or widen the audience, and it never invents Executive or "all"."""
    if doc.needs_review:                       # a quarantined document quarantines every chunk
        return ChunkClassification([], doc.tier, False, ["document quarantined"], False, True)

    required, reasons = doc.tier, []
    for pattern, tier, label in SENSITIVE_PATTERNS:
        if pattern.search(chunk_text) and TIER_RANK[tier] > TIER_RANK[required]:
            required = tier
            reasons.append(f"{label} -> {tier}")
    for tier, terms in SENSITIVE_TERMS.items():
        hits = term_hits(chunk_text, terms)
        if hits and TIER_RANK[tier] > TIER_RANK[required]:
            required = tier
            reasons.append(f"term '{hits[0]}' -> {tier}")

    roles = list(doc.roles)
    if doc.scope_all and TIER_RANK[required] > TIER_RANK[MAX_TIER_FOR_ALL_ROLES]:
        # An org-wide document contains something above INTERNAL. Do NOT convert it to a department
        # and do NOT leave it org-wide: quarantine just this chunk for manual review.
        reasons.append(f'org-wide chunk contains {required} content; "all" not permitted above '
                       f"{MAX_TIER_FOR_ALL_ROLES} -> quarantined")
        return ChunkClassification([], DEFAULT_SENSITIVITY_TIER, True, reasons, False, True)

    if TIER_RANK[required] > TIER_RANK[doc.tier] and len(roles) > 1:
        scores = keyword_scores(chunk_text, ROLE_KEYWORDS)
        about = [r for r, sc in scores.items() if sc >= RULE_MIN_ROLE_SCORE]
        narrowed = [r for r in roles if r in about]
        if narrowed and len(narrowed) < len(roles):     # never to an empty set; only ever a subset
            roles = narrowed
            reasons.append(f"narrowed roles to {roles}")

    overridden = required != doc.tier or roles != doc.roles
    return ChunkClassification(roles, required, overridden, reasons, doc.scope_all, False)
