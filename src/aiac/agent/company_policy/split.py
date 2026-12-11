"""The split (one LLM pass, with aiac's own LLM settings, ``LLM_*``) and its check against the
facts it was given."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from typing import Any, TypeVar

from langchain_core.messages import BaseMessage

from .dg_rules import ORGANISATION, Scope, errors_of, numbered, template
from .dg_vocabulary import DgVocabulary
from .models import KINDS, DataRetry, DataRule, Draft, Quote, Split, Unclear
from .prompts import build_data_retry_messages, build_requote_messages, build_split_messages

_Answer = TypeVar("_Answer", Draft, Quote, DataRetry)

# The reasons a refused rule is reported with in the split's unmatched (role rules) or unclear
# (data rules).
NOT_VERBATIM = "not quoted verbatim"
KIND_UNCLEAR = "kind unclear"
NOT_A_DG_RULE = "not a rule dg takes"


def _split_call(messages: list[BaseMessage], schema: type[_Answer] = Draft) -> _Answer:
    """THE split's LLM seam: the split's pass (``Draft``), each quote's retry (``Quote``) and each data
    sentence's retry (``DataRetry``)."""
    from aiac.agent.llm import build_llm, call_with_retry, load_llm_settings

    settings = load_llm_settings()
    runnable = build_llm(settings).with_structured_output(schema)
    result = call_with_retry(runnable, messages, settings=settings)
    return result if isinstance(result, schema) else schema.model_validate(result)


def split(
    text: str,
    operations: Mapping[str, str],
    agents: Mapping[str, str],
    roles: list[str],
    catalogue: Mapping[str, Mapping[str, Any]],
    vocabulary: DgVocabulary,
    scope: Scope = ORGANISATION,
    policy_version: str = "",
) -> Split:
    """Split the policy text against the operations (name -> description), the agents (name ->
    description), the roles, dg's catalogue (id -> describing fields) and dg's rule vocabulary, for
    the scope the policy is (the organisation's, or one agent's: then ``agents`` is that agent).
    An empty policy is no rules, with no LLM call.

    - Role rules: each quotes a verbatim clause (``quoted``) and is a grant or a restrict
      (``classified``); their names are checked by ``checked``.
    - Data rules: each is dg's rule template filled from one sentence, quoting it whole, and checked
      against dg's schema, the contract's fields and outcomes, the scope, the agents and the roles
      (``written``). A sentence whose rules fail is asked for once more; still failing, it is
      reported in ``unclear``, never kept in part.
    - Sentences neither kind expresses, conflicts and instructions inside the policy are reported in
      ``unclear`` with a reason; one that only permits what is allowed anyway makes nothing."""
    if not text.strip():
        return Split()
    facts = (operations, agents, roles, catalogue, vocabulary, scope)
    draft = _split_call(build_split_messages(text, *facts))
    out = classified(quoted(Split(role_rules=draft.role_rules), text))
    out.unclear = [_quoted_unclear(u, text) for u in draft.unclear]
    rules, unclear = written(draft.data_rules, text, facts, policy_version=policy_version)
    out.data_rules = rules
    out.unclear += unclear
    return out


def _verbatim_span(clause: str, policy: str) -> tuple[int, int] | None:
    words = clause.split()
    if not words:
        return None
    found = re.search(r"\s+".join(map(re.escape, words)), policy)
    return found.span() if found else None


def _verbatim(clause: str, policy: str) -> str | None:
    """The clause as the policy writes it, when it is a verbatim substring of the policy; a
    difference of whitespace alone (a line break the model wrote as a space) still matches, and
    the policy's own characters are kept."""
    span = _verbatim_span(clause, policy)
    return policy[span[0] : span[1]] if span else None


# Where a sentence of the policy may begin: the policy's start, after a sentence's end, or at the
# start of a line (after a list marker); and where it may end.
_STARTS = re.compile(r"(?:(?:\A|\n)\s*(?:(?:[-*•]|\d+[.)])\s+)?|[.!?][\"')\]]*\s+)\Z")
_ENDS_WITH_STOP = re.compile(r"[.!?][\"')\]]*\Z")


def _full_sentence(clause: str, policy: str) -> str | None:
    """The clause as the policy writes it, when it is verbatim and a whole sentence of the policy: it
    begins where a sentence begins and ends with its final punctuation (or where its line or the
    policy ends). Never widened to one: a clause that is not is refused or asked for again."""
    span = _verbatim_span(clause, policy)
    if span is None:
        return None
    start, end = span
    before, found, after = policy[:start], policy[start:end], policy[end:]
    if not _STARTS.search(before):
        return None
    if _ENDS_WITH_STOP.search(found):
        return found if not after or after[0].isspace() else None
    return found if not after.strip() or after[: len(after) - len(after.lstrip())].count("\n") else None


def _quoted_unclear(entry: Unclear, policy: str) -> Unclear:
    """An unclear entry with its text as the policy writes it, when it is verbatim; kept as the model
    gave it otherwise: it is a report, not a rule."""
    return entry.model_copy(update={"text": _verbatim(entry.text, policy) or entry.text})


def refused(text: str) -> str:
    """The split's unmatched entry for a rule refused because its text is not a verbatim clause."""
    return f"{NOT_VERBATIM}: {text}"


def unclear(text: str) -> str:
    """The split's unmatched entry for a role rule refused because its kind is neither grant nor
    restrict."""
    return f"{KIND_UNCLEAR}: {text}"


def classified(found: Split) -> Split:
    """Each role rule kept only when the model classified it as a grant or a restrict; one whose
    kind is unclear (or missing, or another word) is refused: dropped and reported in unmatched
    (``unclear``). A kind is never guessed from the sentence here."""
    out = found.model_copy(update={"role_rules": [], "unmatched": list(found.unmatched)})
    for rule in found.role_rules:
        if rule.kind in KINDS:
            out.role_rules.append(rule)
        else:
            out.unmatched.append(unclear(rule.text))
    return out


def quoted(found: Split, policy: str) -> Split:
    """Each role rule's text checked against the policy: kept when it is a verbatim clause of it. For
    a rule whose text is not, the model is asked once more, for that rule alone, with the policy and
    the text it gave, for a verbatim clause; when that is still not one, the rule is refused: it is
    dropped and reported in unmatched (``refused``). No clause is ever guessed."""
    out = found.model_copy(update={"role_rules": [], "unmatched": list(found.unmatched)})
    for rule in found.role_rules:
        clause = _verbatim(rule.text, policy)
        if clause is None:
            retry = _split_call(build_requote_messages(policy, rule.model_dump(exclude={"text"}), rule.text), Quote)
            clause = _verbatim(retry.text, policy)
        if clause is None:
            out.unmatched.append(refused(rule.text))
        else:
            out.role_rules.append(rule.model_copy(update={"text": clause}))
    return out


def _quote_sentence(rule: DataRule, policy: str) -> str | None:
    """A data rule's sentence, whole and verbatim; asked for once more when it is not."""
    sentence = _full_sentence(rule.text, policy)
    if sentence is None:
        retry = _split_call(
            build_requote_messages(policy, rule.model_dump(exclude={"text"}), rule.text, data_rule=True), Quote
        )
        sentence = _full_sentence(retry.text, policy)
    return sentence


def _rules_of(drafts: list[DataRule], facts: tuple, policy_version: str) -> tuple[list[dict], list[str]]:
    """The written rules of one sentence's data rules, and every error any of them has."""
    _, agents, roles, _, vocabulary, scope = facts
    rules, errors = [], []
    for draft in drafts:
        for rule in template(draft, scope, policy_version):
            rules.append(rule)
            errors += errors_of(rule, vocabulary, scope=scope, agents=agents, roles=roles)
    if not rules:
        errors.append("no data rule")
    return rules, errors


def written(
    drafts: list[DataRule], policy: str, facts: tuple, policy_version: str = ""
) -> tuple[list[dict], list[Unclear]]:
    """The split's data rules as dg's rule format, and the sentences reported instead.

    Each rule's sentence is quoted whole and verbatim (asked for once more when not; then refused).
    The rules of one sentence are checked together (``errors_of``); when any fails, the model is
    asked once more for that sentence's rules, given the errors; when they still fail, or the model
    answers that the sentence cannot be written, the sentence is reported with the reason and none
    of its rules is kept."""
    by_sentence: dict[str, list[DataRule]] = {}
    reported: list[Unclear] = []
    for draft in drafts:
        sentence = _quote_sentence(draft, policy)
        if sentence is None:
            reported.append(
                Unclear(
                    text=draft.text, reason=f"{NOT_VERBATIM}: the rule's sentence is not copied whole from the policy"
                )
            )
            continue
        by_sentence.setdefault(sentence, []).append(draft.model_copy(update={"text": sentence}))

    rules: list[dict] = []
    for sentence, group in by_sentence.items():
        found, errors = _rules_of(group, facts, policy_version)
        if errors:
            retry = _split_call(build_data_retry_messages(policy, sentence, group, errors, *facts), DataRetry)
            if retry.unclear_reason.strip() and not retry.data_rules:
                reported.append(Unclear(text=sentence, reason=retry.unclear_reason.strip()))
                continue
            group = [r.model_copy(update={"text": sentence}) for r in retry.data_rules]
            found, errors = _rules_of(group, facts, policy_version)
        if errors:
            reported.append(Unclear(text=sentence, reason=f"{NOT_A_DG_RULE}: {'; '.join(errors)}"))
        else:
            rules += found
    return numbered(rules), reported


def checked(
    found: Split,
    operations: Collection[str],
    agents: Collection[str],
    roles: Collection[str],
) -> Split:
    """The split with every role rule's name checked against the facts: a role rule naming an
    operation, agent or role that does not exist is moved to unmatched, never enforced in part, and
    one that is neither a grant nor a restrict is refused as ``classified`` refuses it. Data rules
    were checked by the split (``errors_of``) and are kept as they are."""
    operations, agents, roles = set(operations), set(agents), set(roles)
    out = found.model_copy(update={"role_rules": [], "unmatched": list(found.unmatched)})
    for rule in found.role_rules:
        if rule.kind not in KINDS:
            out.unmatched.append(unclear(rule.text))
        elif (
            (set(rule.operations) - operations)
            or (set(rule.agents) - agents)
            or not rule.roles
            or (set(rule.roles) - roles)
        ):
            out.unmatched.append(rule.text)
        else:
            out.role_rules.append(rule)
    return out
