"""The split (one LLM pass, with aiac's own LLM settings, ``LLM_*``) and its check against the
facts it was given."""

from __future__ import annotations

from collections.abc import Collection, Mapping

from langchain_core.messages import BaseMessage

from .models import Split
from .prompts import build_split_messages


def _split_call(messages: list[BaseMessage]) -> Split:
    """THE split's LLM seam."""
    from aiac.agent.llm import build_llm, call_with_retry, load_llm_settings

    settings = load_llm_settings()
    runnable = build_llm(settings).with_structured_output(Split)
    result = call_with_retry(runnable, messages, settings=settings)
    return result if isinstance(result, Split) else Split.model_validate(result)


def split(
    text: str,
    operations: Mapping[str, str],
    agents: Mapping[str, str],
    roles: list[str],
    catalogue: Mapping[str, Mapping[str, str]],
) -> Split:
    """Split the policy text against the operations (name -> description), the agents (name ->
    description), the roles and dg's catalogue (id -> describing fields). An empty policy is no
    rules, with no LLM call. The result is not checked yet: see ``checked``."""
    if not text.strip():
        return Split()
    return _split_call(build_split_messages(text, operations, agents, roles, catalogue))


def checked(
    found: Split,
    operations: Collection[str],
    agents: Collection[str],
    roles: Collection[str],
    dg_ids: Collection[str],
) -> Split:
    """The split with every name checked against the facts: a rule naming an operation, agent,
    role or catalogue rule that does not exist is moved to unmatched, never enforced in part."""
    operations, agents, roles, dg_ids = set(operations), set(agents), set(roles), set(dg_ids)
    out = Split(unmatched=list(found.unmatched))
    for rule in found.role_rules:
        if (set(rule.operations) - operations) or (set(rule.agents) - agents) or not rule.roles or (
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
