"""Policy Rules Builder graph: fetch -> propose -> precheck -> audit -> build.

Hides LangGraph behind two plain functions (build_role_rules / build_scope_rules)
that return list[PolicyRule]. The LLM is built lazily (never at import) and every
structured call is transport-retried via a call-time tenacity Retrying. On failure
the builder RAISES (policy-source failure, LLM failure after retries, audit-budget
exhaustion) -- never a silent []. An auditor-approved empty selection is a valid [].
"""

import logging
import re
from typing import Any, NotRequired, TypedDict, TypeVar, cast

from langchain_core.messages import BaseMessage
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel

from aiac.agent.llm import LLMAccessError as _LLMAccessError
from aiac.agent.llm import LLMCredentialsError as _LLMCredentialsError
from aiac.agent.llm import UnparseableLLMResponseError as _UnparseableLLMResponseError
from aiac.agent.llm import build_llm, call_with_retry, load_llm_settings, raise_sanitized
from aiac.idp.configuration.models import Role, Scope
from aiac.policy.model.models import PolicyRule, RuleEffect

from .policy_source import get_policy_source
from .prompts import build_auditor_messages, build_proposer_messages

logger = logging.getLogger(__name__)
MAX_AUDIT_RETRIES = 3


class _Selection(BaseModel):
    """Common proposer-output shape; the direction-specific names field is read
    by name (names_field) while reasoning is accessed directly."""

    reasoning: str


# The deny name lists default to empty (no prohibition) so allow-only producers and the pre-#123
# mocks keep working byte-identically -- the same reason PolicyRule.effect defaults to ALLOW. A
# digested policy states every prohibition explicitly per pair, so there is no exclusivity flag and
# no derived complement (see the PRB spec's "digested input retires exclusivity handling" decision).
class RuleBasis(BaseModel):
    """What one rule of a role-focal proposal rests on, in the focal role's own description.

    ``basis``: the description's words, quoted verbatim (one or more whole sentences).
    ``sentences``: the numbers of those sentences, as the prompt lists them (1-based); the fallback
    when a quote is not verbatim. ``limit``: the description itself explicitly forbids the action
    ("never", "doesn't") -- false for a grant, and for a prohibition only the scenario policy states.
    Every field but the name defaults, so a partial answer still parses."""

    scope_name: str
    basis: list[str] = []
    sentences: list[int] = []
    limit: bool = False


class RoleSelection(_Selection):
    granted_scope_names: list[str]
    denied_scope_names: list[str] = []  # explicit prohibitions about the focal role
    # One entry per granted or denied scope (#14). Defaults to empty so a model, mock or producer
    # that does not return it parses unchanged; a rule without an entry carries no basis.
    rule_bases: list[RuleBasis] = []


class ScopeSelection(_Selection):
    roles_with_access_names: list[str]
    roles_denied_access_names: list[str] = []  # explicit prohibitions about the focal scope


class Contradiction(BaseModel):
    candidate_name: str
    description: str  # which policy statements collide; names the kind (direct conflict vs coarse-scope)


class AuditVerdict(BaseModel):
    approved: bool
    reason: str | None = None
    contradictions: list[Contradiction] = []


class PolicyRulesBuilderBaseError(Exception): ...


class PolicyRulesBuilderError(PolicyRulesBuilderBaseError): ...


class LLMAccessError(_LLMAccessError, PolicyRulesBuilderBaseError):
    """Raised by ``_structured_call`` when the LLM endpoint stays unreachable after the transport
    retry budget is exhausted (a transient failure that never cleared). The message is sanitized --
    it never carries the endpoint / host / API key; the raw transport error is chained on
    ``__cause__`` for internal logging only.

    Specialises the shared ``aiac.agent.llm.LLMAccessError`` into the PRB's
    ``PolicyRulesBuilderBaseError`` hierarchy so the controller/eventbus routing that catches PRB
    errors by type keeps working unchanged."""


class UnparseableLLMResponseError(_UnparseableLLMResponseError, PolicyRulesBuilderBaseError):
    """Raised by ``_structured_call`` when the LLM is REACHABLE but its response cannot be parsed /
    fails schema validation (a non-transient failure, so it is not retried). Distinct from
    ``LLMAccessError`` (endpoint unreachable) so a consumer can tell the two apart. Sanitized the
    same way -- no endpoint / host / API key in the message; original error chained on ``__cause__``.

    Specialises the shared ``aiac.agent.llm.UnparseableLLMResponseError`` into the PRB's
    ``PolicyRulesBuilderBaseError`` hierarchy (see ``LLMAccessError``)."""


class LLMCredentialsError(_LLMCredentialsError, PolicyRulesBuilderBaseError):
    """Raised by ``_structured_call`` when the LLM endpoint refuses the credentials (HTTP 401 / 403:
    for example a revoked API key). Not retried. Distinct from ``UnparseableLLMResponseError`` so the
    log names the real cause. Sanitized the same way; original error chained on ``__cause__``.

    Specialises the shared ``aiac.agent.llm.LLMCredentialsError`` into the PRB's
    ``PolicyRulesBuilderBaseError`` hierarchy (see ``LLMAccessError``)."""


class PolicyContradictionError(PolicyRulesBuilderBaseError):
    """Raised when the policy GENUINELY both grants and prohibits the same (focal, candidate) pair
    (a direct conflict or a coarse-scope granularity mismatch). Carries the focal entity and ALL
    genuine contradictions in a single raise; the PRB fails closed (withholds the focal entity's
    whole rule set). This is a policy finding, not a builder failure -- deliberately NOT a
    ``PolicyRulesBuilderError`` -- and it short-circuits past retry (retrying can't fix a real
    conflict). The *treatment* of a report is a separate, deferred concern."""

    def __init__(self, focal: str, contradictions: list[Contradiction]):
        self.focal = focal
        self.contradictions = contradictions
        detail = "; ".join(f"{c.candidate_name}: {c.description}" for c in contradictions)
        super().__init__(f"Policy contradiction for {focal}: {detail}")


class _PRBWorking(TypedDict):
    policy_text: str
    selected_names: list[str]
    denied_names: list[str]
    conflict_names: list[str]
    reasoning: str
    approved: bool
    audit_feedback: str | None
    retry_count: int
    rules: list[PolicyRule]
    rule_bases: NotRequired[list[RuleBasis]]  # role-focal only; the last proposal's


class RoleRulesState(_PRBWorking):
    role: Role
    scopes: list[Scope]


class ScopeRulesState(_PRBWorking):
    roles: list[Role]
    scope: Scope


T = TypeVar("T", bound=BaseModel)


def _build_llm():  # lazy -- NEVER called at import. Patchable seam kept for the PRB's tests.
    """Build the PRB's LLM client from its own ``LLM_*`` settings profile."""
    return build_llm(load_llm_settings())


def _structured_call(schema: type[T], messages: list[BaseMessage]) -> T:
    """THE seam. Behavior tests patch this. Delegates the client build + transport retry to the
    shared ``aiac.agent.llm`` seam (on the PRB's own ``LLM_*`` settings profile), then folds any
    surviving failure into the PRB's own typed, sanitized error subclasses (so consumers that catch
    ``PolicyRulesBuilderBaseError`` are unaffected).

    Only transient failures (``aiac.shared.upstream.is_transient``: connection errors / timeouts /
    5xx / HTTP 408 and 429) are retried — a permanent failure (e.g. a bad request, a validation
    error, or a 429 for an exhausted quota) fails identically on every attempt, so it is surfaced
    immediately."""
    settings = load_llm_settings()  # PRB profile: the bare LLM_* vars
    runnable = _build_llm().with_structured_output(schema)
    try:
        return cast(T, call_with_retry(runnable, messages, settings=settings))
    except Exception as err:
        # raise_sanitized classifies the ORIGINAL error exactly as the retry loop did (transient
        # exhaustion -> LLMAccessError; refused credentials, HTTP 401/403 -> LLMCredentialsError;
        # reachable-but-unparseable -> UnparseableLLMResponseError), with a STATIC endpoint-free
        # message and the raw error chained on __cause__. The PRB subclasses are passed so the
        # raised type stays inside PolicyRulesBuilderBaseError.
        raise_sanitized(
            err,
            access_error=LLMAccessError,
            unparseable_error=UnparseableLLMResponseError,
            credentials_error=LLMCredentialsError,
        )


# shared node helpers (typed against _PRBWorking; direction specifics passed as kwargs)
def _fetch(state: _PRBWorking) -> dict[str, Any]:
    return {"policy_text": get_policy_source().fetch()}


def _propose(
    state: _PRBWorking,
    *,
    focal: str,
    candidates: str,
    contract: str,
    direction: str,
    schema: type[_Selection],
    names_field: str,
    denied_names_field: str,
) -> dict[str, Any]:
    msgs = build_proposer_messages(
        state["policy_text"], focal, candidates, contract, state["audit_feedback"], direction=direction
    )
    sel = _structured_call(schema, msgs)
    out: dict[str, Any] = {
        "selected_names": list(getattr(sel, names_field)),
        "denied_names": list(getattr(sel, denied_names_field)),
        "reasoning": sel.reasoning,
    }
    if isinstance(sel, RoleSelection):
        out["rule_bases"] = list(sel.rule_bases)
    return out


def _precheck(state: _PRBWorking, *, candidate_names: set[str]) -> dict[str, Any]:
    """Filter both name lists to the candidate set (symmetric hallucination-drop for grants
    and denies)."""
    keep = [n for n in state["selected_names"] if n in candidate_names]
    dropped = [n for n in state["selected_names"] if n not in candidate_names]
    keep_denied = [n for n in state["denied_names"] if n in candidate_names]
    dropped_denied = [n for n in state["denied_names"] if n not in candidate_names]
    if dropped or dropped_denied:
        logger.warning("PRB precheck dropped hallucinated names: granted=%s denied=%s", dropped, dropped_denied)
    # Deterministic overlap signal: a candidate in BOTH lists. Denies are purely the explicit
    # prohibitions now, so overlap can only come from an explicit denied-name that is also granted
    # -- a direct conflict or coarse-scope mismatch. precheck resolves nothing;
    # the auditor adjudicates each conflict name as genuine (raise) vs generation error (retry).
    denied_set = set(keep_denied)
    conflict = [n for n in keep if n in denied_set]
    return {"selected_names": keep, "denied_names": keep_denied, "conflict_names": conflict}


def _audit(state: _PRBWorking, *, focal: str, candidates: str, direction: str) -> dict[str, Any]:
    verdict = _structured_call(
        AuditVerdict,
        build_auditor_messages(
            state["policy_text"],
            focal,
            candidates,
            state["selected_names"],
            state["denied_names"],
            state["conflict_names"],
            direction=direction,
        ),
    )
    # Three-way routing. A genuine contradiction short-circuits past retry (retrying can't fix a
    # real conflict) and fails closed regardless of the audit budget; the raise IS the report.
    if verdict.contradictions:
        raise PolicyContradictionError(focal, verdict.contradictions)
    if verdict.approved:
        return {"approved": True}
    # Ordinary rejection (includes a generation-error overlap the auditor did NOT deem genuine):
    # feed the reason back and re-propose on the shared budget.
    if state["retry_count"] >= MAX_AUDIT_RETRIES:
        raise PolicyRulesBuilderError(f"Auditor rejected after {MAX_AUDIT_RETRIES} retries: {verdict.reason}")
    return {"approved": False, "audit_feedback": verdict.reason, "retry_count": state["retry_count"] + 1}


def _route(state: _PRBWorking) -> str:
    return "approved" if state["approved"] else "rejected"


# Focal-string format contract. The auditor raise carries the focal entity as a plain string
# built here; ``conflict_detection.report_from_contradictions`` parses it back to recover the axis
# and name. These prefixes are the single source of truth for both sides -- the producer here and
# the consumer there import the SAME constants, so the coupling is explicit and a format change
# cannot silently drift the parser into its SCOPE fallback.
ROLE_FOCAL_PREFIX = "role name="
SCOPE_FOCAL_PREFIX = "scope name="


def _role_focal(r: Role) -> str:
    return f"{ROLE_FOCAL_PREFIX}{r.name}: {r.description or ''}"


def _scope_focal(s: Scope) -> str:
    return f"{SCOPE_FOCAL_PREFIX}{s.name}: {s.description or ''}"


def _scope_cands(ss: list[Scope]) -> str:
    # A shared scope (D32) has one copy for each owner: the same id and name, another serviceId. The
    # LLM decides it once, so list each scope id one time (its first copy, in candidate order). The
    # build node still iterates over every copy (``_assemble_rules``), so each owner's SPM gets the rule.
    first_copies: dict[str, Scope] = {}
    for s in ss:
        first_copies.setdefault(s.id, s)
    return "\n".join(_scope_focal(s) for s in first_copies.values())


def _role_cands(rs: list[Role]) -> str:
    return "\n".join(_role_focal(r) for r in rs)


_ROLE_CONTRACT = (
    "Return granted_scope_names (subset of candidate scope names), denied_scope_names (explicit "
    "prohibitions, subset of candidates) + reasoning."
)

# The per-rule basis contract (#14), appended to the role-focal proposer's contract after the focal
# description's numbered sentences. The model -- not a word match downstream -- says which of the
# description's sentences each rule rests on and whether the description itself forbids the action.
_ROLE_BASIS_CONTRACT = (
    "Also return rule_bases: one entry for EVERY name in granted_scope_names and denied_scope_names, "
    "with scope_name (that name); basis (the sentence or sentences of the FOCAL ROLE's description "
    "the rule rests on, copied VERBATIM, character for character -- whole sentences, never a "
    "paraphrase, never words from the policy or a candidate's description; empty when the rule rests "
    "only on the scenario policy); sentences (the numbers of those sentences in the list above); and "
    "limit. limit is true ONLY for a denied name the focal role's OWN description explicitly forbids "
    "('never', 'does not', 'doesn't', 'must not'); it is false for every granted name, and for a "
    "prohibition only the scenario policy states. A limit covers exactly the operations it names, "
    "judged against each candidate's own description: a description that says the role never CHANGES "
    "something limits the candidates that change it, never one that only reads it (e.g. 'never "
    "relabels issues' limits a candidate that sets or changes labels, not one that only gets or "
    "lists labels). A candidate the description neither grants nor forbids is in neither list."
)

_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def _description_sentences(description: str | None) -> list[str]:
    """The description's sentences, whitespace collapsed, in order: what the prompt numbers and what
    a basis named by number resolves to."""
    text = " ".join((description or "").split())
    return [x for x in _SENTENCE_END.split(text) if x.strip(" .!?")]


def _role_contract(role: Role) -> str:
    """The role-focal proposer's contract: the names, plus a basis per rule over the focal role's
    numbered description sentences."""
    numbered = "\n".join(f"{i}. {x}" for i, x in enumerate(_description_sentences(role.description), 1))
    return (
        f"{_ROLE_CONTRACT}\n\nFOCAL ROLE DESCRIPTION SENTENCES:\n{numbered or '(none)'}\n\n{_ROLE_BASIS_CONTRACT}"
    )


def _ground_basis(description: str | None, rb: RuleBasis | None, effect: RuleEffect) -> dict[str, Any]:
    """A rule's basis fields, checked against the focal role's description: the model's quote when
    every part of it is verbatim (whitespace aside); else the sentences it numbered; else the whole
    description -- marked by ``basis_source``, never a paraphrase. ``limit`` holds only for a DENY.
    No entry (an older answer, or a scenario-policy-only rule with nothing quoted) leaves the
    defaults."""
    text = " ".join((description or "").split())
    if rb is None or not text:
        return {}
    limit = rb.limit and effect == RuleEffect.DENY
    quotes = [" ".join(q.split()) for q in rb.basis]
    quotes = [q for q in quotes if q]
    if quotes and all(q in text for q in quotes):
        return {"basis": " ".join(quotes), "basis_source": "quoted", "limit": limit}
    if not quotes and not rb.sentences:
        return {"limit": limit}  # the rule rests on the scenario policy alone
    said = _description_sentences(text)
    named = [said[i - 1] for i in dict.fromkeys(rb.sentences) if 1 <= i <= len(said)]
    if quotes:
        logger.warning("PRB basis for %s is not verbatim in the description; replaced", rb.scope_name)
    if named:
        return {"basis": " ".join(named), "basis_source": "sentence", "limit": limit}
    return {"basis": text, "basis_source": "description", "limit": limit}
_SCOPE_CONTRACT = (
    "Return roles_with_access_names (subset of candidate role names), roles_denied_access_names "
    "(explicit prohibitions, subset of candidates) + reasoning."
)

# Explicit gate-direction framing, passed to BOTH the proposer and the auditor (the auditor
# previously got NO axis hint, so a focal whose name echoes a policy domain -- e.g. an agent
# ``*.source_operations`` role -- dragged it onto the SUBJECT axis and it adjudicated the
# proposal against user roles that are not candidates at all). Each string names what the focal
# is, what the candidates are, and that entities named only in the policy prose are NOT candidates.
_ROLE_DIRECTION = (
    "GATE DIRECTION -- capability gate. The FOCAL ENTITY is a ROLE; every CANDIDATE is a SCOPE. "
    "Decide which candidate SCOPES the focal role is granted (and, only if the SCENARIO policy "
    "prohibits or restricts this role, which it is denied). A grant rests on the focal role's OWN "
    "capability description matched to a candidate scope's description (rule 3) plus any scenario-"
    "policy statement about THIS role. Every name you output MUST be one of the candidate SCOPES "
    "listed below: any other entity -- a user role, a subject, anything named only in the policy "
    "prose -- is NOT a candidate in this gate, must never appear in your grant or prohibition lists, "
    "and is not by itself a basis to grant or deny the focal role."
)
_SCOPE_DIRECTION = (
    "GATE DIRECTION -- subject gate. The FOCAL ENTITY is a SCOPE; every CANDIDATE is a ROLE. "
    "Decide which candidate ROLES are granted access to the focal scope (and, only if the SCENARIO "
    "policy prohibits or restricts, which are denied). Every name you output MUST be one of the "
    "candidate ROLES listed below: any other entity -- a scope, a capability, anything named only in "
    "the policy prose -- is NOT a candidate in this gate and must never appear in your grant or "
    "prohibition lists."
)


def _assemble(state_type: type, propose, precheck, audit, build):
    """Wire the shared fetch -> propose -> precheck -> audit -> build shape with the
    audit -> propose retry edge. Both directions differ only in their four closures."""
    g = StateGraph(state_type)
    g.add_node("fetch", _fetch)
    g.add_node("propose", propose)
    g.add_node("precheck", precheck)
    g.add_node("audit", audit)
    g.add_node("build", build)
    g.add_edge(START, "fetch")
    g.add_edge("fetch", "propose")
    g.add_edge("propose", "precheck")
    g.add_edge("precheck", "audit")
    g.add_conditional_edges("audit", _route, {"approved": "build", "rejected": "propose"})
    g.add_edge("build", END)
    return g.compile()


def _assemble_rules(candidates, granted_names, denied_names, make_rule):
    """The single build-node rule assembly: ALLOW from the granted names, then DENY from the
    (candidate-filtered) explicit prohibitions -- each in candidate order, every rule rebuilt from
    the typed candidate (never LLM string fields). ``make_rule(candidate, effect)`` constructs the
    PolicyRule for the pass's direction (role-focal or scope-focal). Shared by both build nodes AND
    the eval best-effort replica (``eval.best_effort_rules``) so the assembly lives in ONE place and
    the eval cannot silently diverge from the real graph. Do not dedup here: each owner's copy of a
    shared scope (D32; one name, one rule per ``serviceId``) must get its own rule."""
    granted = set(granted_names)
    denied = set(denied_names)
    allows = [make_rule(c, RuleEffect.ALLOW) for c in candidates if c.name in granted]
    denies = [make_rule(c, RuleEffect.DENY) for c in candidates if c.name in denied]
    return allows + denies


def build_role_graph():
    """Role-focal PRB graph: given a focal role, decide which candidate scopes it is granted and
    which it is explicitly prohibited. ALLOW from the granted names, DENY from the explicit
    prohibitions -- no exclusivity complement (digested input states prohibitions per pair)."""

    def propose(s: RoleRulesState) -> dict[str, Any]:
        return _propose(
            s,
            focal=_role_focal(s["role"]),
            candidates=_scope_cands(s["scopes"]),
            contract=_role_contract(s["role"]),
            direction=_ROLE_DIRECTION,
            schema=RoleSelection,
            names_field="granted_scope_names",
            denied_names_field="denied_scope_names",
        )

    def precheck(s: RoleRulesState) -> dict[str, Any]:
        return _precheck(s, candidate_names={sc.name for sc in s["scopes"]})

    def audit(s: RoleRulesState) -> dict[str, Any]:
        return _audit(s, focal=_role_focal(s["role"]), candidates=_scope_cands(s["scopes"]), direction=_ROLE_DIRECTION)

    def build(s: RoleRulesState) -> dict[str, Any]:
        bases = {rb.scope_name: rb for rb in s.get("rule_bases") or []}
        description = s["role"].description
        rules = _assemble_rules(
            s["scopes"],
            s["selected_names"],
            s["denied_names"],
            lambda sc, effect: PolicyRule(
                role=s["role"], scope=sc, effect=effect, **_ground_basis(description, bases.get(sc.name), effect)
            ),
        )
        return {"rules": rules}

    return _assemble(RoleRulesState, propose, precheck, audit, build)


def build_scope_graph():
    def propose(s: ScopeRulesState) -> dict[str, Any]:
        return _propose(
            s,
            focal=_scope_focal(s["scope"]),
            candidates=_role_cands(s["roles"]),
            contract=_SCOPE_CONTRACT,
            direction=_SCOPE_DIRECTION,
            schema=ScopeSelection,
            names_field="roles_with_access_names",
            denied_names_field="roles_denied_access_names",
        )

    def precheck(s: ScopeRulesState) -> dict[str, Any]:
        return _precheck(s, candidate_names={r.name for r in s["roles"]})

    def audit(s: ScopeRulesState) -> dict[str, Any]:
        return _audit(s, focal=_scope_focal(s["scope"]), candidates=_role_cands(s["roles"]), direction=_SCOPE_DIRECTION)

    def build(s: ScopeRulesState) -> dict[str, Any]:
        rules = _assemble_rules(
            s["roles"],
            s["selected_names"],
            s["denied_names"],
            lambda r, effect: PolicyRule(role=r, scope=s["scope"], effect=effect),
        )
        return {"rules": rules}

    return _assemble(ScopeRulesState, propose, precheck, audit, build)


ROLE_GRAPH = build_role_graph()  # module-level compile is safe (never builds the LLM)
SCOPE_GRAPH = build_scope_graph()


def build_role_rules(role: Role, scopes: list[Scope]) -> list[PolicyRule]:
    state: RoleRulesState = {
        "role": role,
        "scopes": scopes,
        # placeholder: the graph's ``fetch`` node (START -> fetch -> propose) populates
        # this via get_policy_source() before ``propose`` reads it -- do not fetch here.
        "policy_text": "",
        "selected_names": [],
        "denied_names": [],
        "conflict_names": [],
        "reasoning": "",
        "approved": False,
        "audit_feedback": None,
        "retry_count": 0,
        "rules": [],
        "rule_bases": [],
    }
    return ROLE_GRAPH.invoke(state)["rules"]


def build_scope_rules(roles: list[Role], scope: Scope) -> list[PolicyRule]:
    state: ScopeRulesState = {
        "roles": roles,
        "scope": scope,
        # placeholder: the graph's ``fetch`` node (START -> fetch -> propose) populates
        # this via get_policy_source() before ``propose`` reads it -- do not fetch here.
        "policy_text": "",
        "selected_names": [],
        "denied_names": [],
        "conflict_names": [],
        "reasoning": "",
        "approved": False,
        "audit_feedback": None,
        "retry_count": 0,
        "rules": [],
    }
    return SCOPE_GRAPH.invoke(state)["rules"]
