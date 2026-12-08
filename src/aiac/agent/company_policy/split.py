"""The split (one LLM pass, with aiac's own LLM settings, ``LLM_*``) and its check against the
facts it was given."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from typing import TypeVar

from langchain_core.messages import BaseMessage

from .models import KINDS, DataRule, Quote, RoleRule, Split
from .prompts import build_requote_messages, build_split_messages

_Answer = TypeVar("_Answer", Split, Quote)

# The reasons a refused rule is reported with in the split's unmatched.
NOT_VERBATIM = "not quoted verbatim"
KIND_UNCLEAR = "kind unclear"


def _split_call(messages: list[BaseMessage], schema: type[_Answer] = Split) -> _Answer:
    """THE split's LLM seam: the split's pass (``Split``) and each quote's retry (``Quote``)."""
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
    catalogue: Mapping[str, Mapping[str, str]],
) -> Split:
    """Split the policy text against the operations (name -> description), the agents (name ->
    description), the roles and dg's catalogue (id -> describing fields). An empty policy is no
    rules, with no LLM call. Each rule's text is a verbatim clause of the policy (``quoted``, which
    asks the model again for a rule whose text is not), and each role rule is a grant or a restrict
    (``classified``: one whose kind is unclear is refused); its names are not checked yet: see
    ``checked``."""
    if not text.strip():
        return Split()
    return classified(quoted(_split_call(build_split_messages(text, operations, agents, roles, catalogue)), text))


def _verbatim(clause: str, policy: str) -> str | None:
    """The clause as the policy writes it, when it is a verbatim substring of the policy; a
    difference of whitespace alone (a line break the model wrote as a space) still matches, and
    the policy's own characters are kept."""
    words = clause.split()
    if not words:
        return None
    found = re.search(r"\s+".join(map(re.escape, words)), policy)
    return found.group(0) if found else None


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
    """Each rule's text checked against the policy: kept when it is a verbatim clause of it. For a
    rule whose text is not, the model is asked once more, for that rule alone, with the policy and
    the text it gave, for a verbatim clause; when that is still not one, the rule is refused: it is
    dropped and reported in unmatched (``refused``). No clause is ever guessed."""
    out = Split(unmatched=list(found.unmatched))

    def quote(rule: RoleRule | DataRule) -> RoleRule | DataRule | None:
        clause = _verbatim(rule.text, policy)
        if clause is None:
            retry = _split_call(build_requote_messages(policy, rule.model_dump(exclude={"text"}), rule.text), Quote)
            clause = _verbatim(retry.text, policy)
        if clause is None:
            out.unmatched.append(refused(rule.text))
            return None
        return rule.model_copy(update={"text": clause})

    out.role_rules = [r for r in map(quote, found.role_rules) if r is not None]
    out.data_rules = [r for r in map(quote, found.data_rules) if r is not None]
    return out


def checked(
    found: Split,
    operations: Collection[str],
    agents: Collection[str],
    roles: Collection[str],
    dg_ids: Collection[str],
) -> Split:
    """The split with every name checked against the facts: a rule naming an operation, agent,
    role or catalogue rule that does not exist is moved to unmatched, never enforced in part. A role
    rule that is neither a grant nor a restrict is refused as ``classified`` refuses it."""
    operations, agents, roles, dg_ids = set(operations), set(agents), set(roles), set(dg_ids)
    out = Split(unmatched=list(found.unmatched))
    for rule in found.role_rules:
        if rule.kind not in KINDS:
            out.unmatched.append(unclear(rule.text))
        elif (set(rule.operations) - operations) or (set(rule.agents) - agents) or not rule.roles or (
            set(rule.roles) - roles
        ):
            out.unmatched.append(rule.text)
        else:
            out.role_rules.append(rule)
    for rule in found.data_rules:
        if not rule.dg_rules or set(rule.dg_rules) - dg_ids:
            out.unmatched.append(rule.text)
        else:
            out.data_rules.append(rule)
    return out
