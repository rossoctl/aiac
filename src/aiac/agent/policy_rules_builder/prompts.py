"""Lean proposer/auditor message builders for both PRB directions.

No worked examples, no scenario domain content. The static system message carries
the task framing plus two shared safety meta-rules (deny-by-default / policy-silence,
and stay strictly scoped to the single focal entity) and two shared mapping rules
(capability projection and relationship scoping — see _MAPPING_RULES). Both the
proposer and the auditor reason under the same rules because both make the same
grant decision. Everything variable — policy text, focal entity, candidates, and
any auditor feedback — goes in the user message so it is observable in tests.

The user message's POLICY block is built from three layers, in order: the
least-privilege deny-by-default directive (``_GRANT_ACCESS`` here in the prompt),
the bundled generic baseline policy (``generic_policy.md`` — agent operator-role
domain confinement, applies to every policy decision), and finally the scenario policy
text. Factoring the universal clauses out of the file means a scenario policy file
only has to state what is specific to that scenario; the baseline is always present.
"""

from pathlib import Path

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage

# Least-privilege framing that heads every POLICY block, before any file-based policy.
_GRANT_ACCESS = "Grant access on a least-privilege basis: allow only what this policy states; deny by default."

# Generic baseline policy, bundled next to this module and prepended to every scenario policy.
# Loaded once at import (static, domain-agnostic — safe to read eagerly).
_GENERIC_POLICY = (Path(__file__).parent / "generic_policy.md").read_text(encoding="utf-8").strip()


def _policy_block(policy_text: str) -> str:
    """Compose the POLICY block in three labeled layers: the least-privilege directive, then the
    generic baseline (explicitly grants-only — never a source of denials), then the scenario policy.
    The labels keep the grants-only baseline distinct from the scenario policy, so no deny is ever
    drawn from the baseline."""
    return (
        f"{_GRANT_ACCESS}\n\n"
        f"BASELINE POLICY (grants only — never a source of denials):\n{_GENERIC_POLICY}\n\n"
        f"SCENARIO POLICY:\n{policy_text}"
    )


# Digest-aware framing, prepended to BOTH system messages. The policy the PRB now reads is a
# DIGESTED policy (see docs/specs/digested-policy.md): its statement kinds tell the model how to
# read each part. Direct grants drive ALLOW/DENY; attribute invariants and role-assignment
# constraints are CONTEXT only (neither maps to a (role, scope) rule under the unchanged model);
# domain knowledge resolves which subjects/resources a statement covers. Headings are read when
# present but never required, so a plain-prose policy still degrades gracefully.
_DIGEST_FRAMING = (
    "The SCENARIO policy is a DIGESTED access-control policy. Read its statement kinds like so:\n"
    "- DIRECT GRANTS (who may — or may not — do what to which resources): the primary evidence for "
    "grants AND prohibitions.\n"
    "- ATTRIBUTE INVARIANTS (constraints on a single entity's OWN attributes and the relationships "
    "between them, e.g. 'managers may not be contractors') and ROLE-ASSIGNMENT CONSTRAINTS (which "
    "roles a user may not hold at once): CONTEXT ONLY — they inform your reasoning but never by "
    "themselves add a grant or a prohibition for a (focal, candidate) pair. A statement about who may "
    "or may not ACCESS a resource is a direct grant, not an attribute invariant.\n"
    "- DOMAIN KNOWLEDGE (the concepts the policy talks about): use it to resolve which subjects and "
    "resources a statement covers (e.g. which roles are 'customer-facing').\n"
    "Section headings may be present; read them when they are, but do not require them.\n"
)

_SAFETY = (
    "Rules:\n"
    "1) Deny by default: grant a pair only when it is supported by evidence about the focal entity "
    "itself — either the provided policy, OR the focal entity's and the candidate's own descriptions "
    "establishing that the candidate performs an operation the scope covers (see rule 3). Policy "
    "silence is not by itself a reason to deny a pair the descriptions already establish, nor a "
    "license to grant one they do not; when neither the policy nor those descriptions support the "
    "pair, do not grant. Silence is a silent non-grant (no rule at all) — NOT an explicit "
    "prohibition (see rule 5). A statement about any OTHER entity is never support (see rule 4).\n"
    "2) Stay strictly scoped to the single focal entity described below; ignore anything else. A "
    "grant requires the focal entity and the candidate to operate in the SAME domain: never pair "
    "across domains — an issues-domain role/scope with a source-domain scope/role, or vice versa — "
    "and a candidate whose domain does not match the focal entity's, or that the policy never "
    "connects to it, earns nothing. (Cross-GRANULARITY within one domain — a fine operation earning "
    "the coarse capability that covers it — is fine and is rule 3; cross-DOMAIN never is.)"
)

# Shared mapping rules appended to BOTH system messages so the proposer and the auditor decide grants
# under the same reasoning (a proposer-only or auditor-only rule lets the two sides diverge).
#
# Rule 3 (capability projection): a scope/capability names a SET of operations; any one covered
#   operation established for a candidate — by the policy OR by the focal/candidate descriptions —
#   grants the whole scope (read-only still counts). Without this, a candidate with partial access to
#   a capability's domain is wrongly dropped — e.g. a read-only "consults issues" subject failing to
#   earn the issue-management agent scope.
# Rule 4 (relationship scoping): a policy may state several distinct access relationships over the
#   same entities. Each grant is judged by what the policy/descriptions establish for THAT candidate
#   in relation to the focal entity; a statement about an entity that is NEITHER the focal entity NOR
#   a candidate describes a different relationship and is never evidence. The "neither focal nor
#   candidate" scoping matters in BOTH directions: focal=scope/candidates=roles (mapping a/b) and
#   focal=role/candidates=scopes (mapping c) — in the latter the focal role's OWN description must
#   still count, so it must not be treated as a non-candidate to ignore. Without this a scope that
#   appears in two relationships bleeds across them — wrongly rejecting a single-subject grant, or
#   inventing an agent-role grant from an unrelated subject statement.
_MAPPING_RULES = (
    "\n3) A scope or capability names a set of operations (see its description). Grant it to a "
    "candidate when the policy — or the focal entity's and the candidate's own descriptions — shows "
    "that candidate performs ANY operation the scope covers. Projection is UPWARD only: a shown "
    "operation earns a COARSER capability scope that already INCLUDES that operation — a candidate "
    "shown to read issues earns an issue-management capability (which covers reading). It NEVER "
    "crosses to a SIBLING operation the candidate is not shown to perform: read access alone earns "
    "no write scope (issues-read does NOT imply issues-write), and write access earns no read-only "
    "scope. Grant each fine-grained scope strictly on the operation it names. COARSE vs FINE: when a "
    "scope's description covers SEVERAL operations (e.g. 'read, create, and update issues, comments, "
    "sub-issues, and pull requests'), a candidate shown to perform AT LEAST ONE of them earns the "
    "whole coarse scope — that is upward projection, and it holds even for a read-only candidate: a "
    "role shown only to READ issues still earns a coarse issue capability that includes reading. The "
    "fact that such a coarse scope ALSO covers operations the candidate is not shown to perform is "
    "NEVER a reason to withhold it; the SIBLING guard above withholds only a scope whose covered "
    "operations are ENTIRELY ones the candidate is not shown to perform (a pure-write scope from a "
    "read-only candidate). A candidate shown to "
    "perform no covered operation is simply not granted (rule 1); that is a non-grant, not a "
    "prohibition.\n"
    "4) A policy may describe several different access relationships over the same entities. Judge "
    "each candidate independently, by what the policy or the descriptions establish for THAT candidate "
    "in relation to the focal entity. Base each grant only on evidence about that specific candidate "
    "and the focal entity; a statement about any OTHER entity — even one sharing the same domain or "
    "theme (e.g. a differently-named role or subject with related access) — concerns a different "
    "relationship and is never evidence for or against the grant, even when it names the focal entity "
    "or the scope. There are NO exceptions: a digested policy states each prohibition explicitly "
    "per pair, so there is no cross-candidate 'only …' inference to make."
)

# Deny contract — appended to BOTH the proposer and auditor system messages so the two halves of
# the LLM contract cannot diverge. Denies come only from the scenario policy and the focal entity's
# own description, never from the grants-only baseline.
_DENY_RULES = (
    "\nThe remaining rules concern PROHIBITIONS. A prohibition has exactly two sources — the SCENARIO "
    "policy and the FOCAL entity's own description — never a candidate's description, and never the "
    "grants-only baseline (see rule 5). If neither the scenario policy nor the focal entity's own "
    "description prohibits a pair (rule 5), return EMPTY denied lists — a "
    "purely permissive policy prohibits nothing; never invent a prohibition to hedge.\n"
    "5) EXPLICIT PROHIBITIONS -> deny. Prohibitive language about a specific pair — 'must not', "
    "'cannot', 'may not', 'is forbidden', 'never', 'except', 'but not', 'read-only' / 'may read but "
    "not write' — records that candidate as a PROHIBITION (a durable DENY), not merely a non-grant. "
    "There are exactly TWO deny sources: (a) the SCENARIO POLICY prohibiting a pair, and (b) the "
    "FOCAL entity's OWN description prohibiting its own access (e.g. a focal role whose description "
    "says it 'does not manage the issue tracker' denies it the issue-management candidate). A "
    "CANDIDATE's description that merely says the candidate does not work in — or does not do — some "
    "domain is background about that candidate's job scope, NOT a prohibition: it yields a SILENT "
    "NON-GRANT (deny-by-default, no rule at all), never a durable DENY. Do not infer a durable "
    "cross-DENY for a candidate from its own job description. A prohibition covers EXACTLY the "
    "operations it names, read against each candidate's own description: one that forbids CHANGING "
    "something (e.g. 'never relabels issues') prohibits the candidates that change it, never a "
    "candidate that only reads it (getting or listing labels) -- such a candidate is a silent "
    "non-grant unless something grants it. The grants-only baseline is NEVER a "
    "source of prohibitions. Silence about a pair imposes NOTHING on anything else — it never denies. "
    "A digested policy states exclusivity as explicit per-pair denies of exactly this kind, so there "
    "is no 'only …' wording to interpret and no complement to derive.\n"
    "6) The grant list and the prohibition list are MUTUALLY EXCLUSIVE, except when the scenario "
    "policy genuinely establishes BOTH a grant and a prohibition for the same candidate (a direct "
    "conflict, or a coarse scope partly permitted and partly forbidden) — then, and only then, list "
    "that candidate in both. That overlap is the contradiction signal; never invent it to hedge."
)

_PROPOSER_SYSTEM = (
    "You map a digested access policy to concrete GRANTS. Your primary task is to select the granted "
    "candidates for the focal entity under least-privilege. Only when the scenario policy explicitly "
    "prohibits access do you also report the prohibited candidates; for a purely permissive policy "
    "the prohibition list is empty.\n" + _DIGEST_FRAMING + _SAFETY + _MAPPING_RULES + _DENY_RULES
)
_AUDITOR_SYSTEM = (
    "You audit a proposed set of grants and prohibitions over a digested access policy. Approve only "
    "if every granted pair is policy-supported — REJECT any grant unsupported by the policy or the "
    "descriptions, any grant in a domain the candidate is not shown to act in, and any grant for a "
    "candidate the policy never mentions. Every prohibited pair must be a genuine explicit-prohibition "
    "deny, and for a purely permissive policy the denied list must be empty. When a candidate is named "
    "in BOTH lists (a conflict), adjudicate it: a genuine grant-and-prohibit collision is a "
    "contradiction (report it), a mere proposer slip is an ordinary rejection.\n"
    + _DIGEST_FRAMING
    + _SAFETY
    + _MAPPING_RULES
    + _DENY_RULES
)


def build_proposer_messages(
    policy_text: str,
    focal: str,
    candidates: str,
    contract: str,
    audit_feedback: str | None,
    *,
    direction: str,
) -> list[BaseMessage]:
    # ``direction`` leads the body so the gate axis (what the focal is, what the candidates are, and
    # that entities named only in the policy prose are NOT candidates) frames how the policy is read
    # — without it a focal whose name echoes a policy domain drags the model onto the wrong axis.
    body = (
        f"{direction}\n\nPOLICY:\n{_policy_block(policy_text)}\n\n"
        f"FOCAL ENTITY:\n{focal}\n\nCANDIDATES:\n{candidates}\n\n{contract}"
    )
    if audit_feedback:
        body += f"\n\nA prior proposal was REJECTED. Fix per this feedback:\n{audit_feedback}"
    return [SystemMessage(content=_PROPOSER_SYSTEM), HumanMessage(content=body)]


def build_auditor_messages(
    policy_text: str,
    focal: str,
    candidates: str,
    selected_names: list[str],
    denied_names: list[str],
    conflict_names: list[str],
    *,
    direction: str,
) -> list[BaseMessage]:
    # Same ``direction`` framing as the proposer: the auditor previously got NO axis hint (the
    # proposer alone received the contract), which let it adjudicate against the wrong candidate set.
    body = (
        f"{direction}\n\nPOLICY:\n{_policy_block(policy_text)}\n\n"
        f"FOCAL ENTITY:\n{focal}\n\nCANDIDATES:\n{candidates}\n\n"
        f"PROPOSED GRANTS (names): {selected_names}\n"
        f"PROPOSED PROHIBITIONS (names): {denied_names}"
    )
    if conflict_names:
        body += (
            f"\n\nCONFLICT (named in BOTH lists): {conflict_names}. For each, decide whether the "
            "policy GENUINELY both grants and prohibits it -- a direct conflict, or a coarse scope "
            "partly permitted and partly forbidden -- versus a mere proposer error. Report genuine "
            "ones in `contradictions` (name the kind in each description); if it is just a proposer "
            "mistake, leave `contradictions` empty and reject with a reason so it can re-propose."
        )
    return [SystemMessage(content=_AUDITOR_SYSTEM), HumanMessage(content=body)]


# --------------------------------------------------------------------------- #
# Explain prompt — read-only policy Conflict-Check diagnostic (feature #154).   #
#                                                                              #
# Used ONLY by the diagnostic assembly's terminal `explain` node, once per     #
# auditor-confirmed (role, scope) contradiction. It does NOT re-adjudicate the  #
# conflict; the auditor already ruled it genuine. It (1) CLASSIFIES the kind    #
# (direct vs coarse_scope -- D11: the typed kind is produced here, not read     #
# from the auditor), (2) extracts VERBATIM granting/prohibiting quotes from the #
# candidate policy text, and (3) explains the collision in plain language.      #
#                                                                              #
# The candidate policy_text is shown RAW (not wrapped in _policy_block): the    #
# quotes are validated as substrings of exactly this text, and the baseline     #
# layer is grants-only so it can never be a source of a prohibiting quote.      #
# The auditor's own `description` is passed as a HINT ONLY (D9/D11) -- never     #
# the proposer's free-form reasoning, which could anchor extraction onto a      #
# hallucinated justification.                                                   #
# --------------------------------------------------------------------------- #
_EXPLAIN_SYSTEM = (
    "You explain a single, ALREADY-CONFIRMED access-policy contradiction for one (role, scope) pair. "
    "An auditor has already ruled that the policy genuinely BOTH grants and prohibits this pair -- do "
    "NOT re-litigate whether the conflict exists. Your job has three parts.\n"
    "1) CLASSIFY the kind, choosing EXACTLY one:\n"
    '   - "direct": the policy grants and prohibits the SAME capability for this pair -- a head-on '
    "grant-vs-prohibit collision on the same scope.\n"
    '   - "coarse_scope": a coarse/broad capability is granted while a finer operation it INCLUDES is '
    "prohibited (or vice versa) -- a granularity mismatch (e.g. management granted, writing forbidden).\n"
    "2) QUOTE the colliding statements VERBATIM. granting_quotes and prohibiting_quotes are each a list "
    "of one or more EXACT substrings copied character-for-character from the POLICY text below: the "
    "statement(s) that GRANT access go in granting_quotes, the statement(s) that PROHIBIT or RESTRICT "
    "it go in prohibiting_quotes. Copy the author's words exactly -- do NOT paraphrase, fix spelling or "
    "punctuation, change quotation marks, or add ellipses. Quote ONLY from the POLICY text, never from "
    "the auditor hint.\n"
    "3) EXPLAIN the collision in one or two plain sentences.\n"
    "The AUDITOR HINT describes the collision to help you locate and classify it; treat it strictly as "
    "a hint -- it is NOT policy text and must never be quoted."
)


def build_explain_messages(
    policy_text: str,
    role: str,
    scope: str,
    description_hint: str,
) -> list[BaseMessage]:
    """Messages for the diagnostic `explain` node: classify a confirmed (role, scope) contradiction
    and extract verbatim granting/prohibiting quotes from ``policy_text``.

    ``policy_text`` is the RAW candidate policy (the same text the quote validator checks substrings
    against -- deliberately NOT wrapped in the baseline ``_policy_block``). ``role`` / ``scope`` are
    human-readable descriptions of the colliding pair. ``description_hint`` is the auditor's own
    ``Contradiction.description`` (a hint for classification/location only -- never a quote source)."""
    body = (
        f"POLICY:\n{policy_text}\n\n"
        f"ROLE:\n{role}\n\nSCOPE:\n{scope}\n\n"
        f"AUDITOR HINT (not policy text -- do not quote):\n{description_hint}\n\n"
        "Classify the conflict kind, extract verbatim granting_quotes and prohibiting_quotes from the "
        "POLICY text above, and explain the collision."
    )
    return [SystemMessage(content=_EXPLAIN_SYSTEM), HumanMessage(content=body)]
