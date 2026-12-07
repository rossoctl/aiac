"""The split (one LLM pass, with aiac's own LLM settings, ``LLM_*``) and its check against the
facts it was given."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping

from langchain_core.messages import BaseMessage

from .models import DataRule, RoleRule, Split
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
    rules, with no LLM call. Each rule's text is a verbatim clause of the policy (``quoted``); its
    names are not checked yet: see ``checked``."""
    if not text.strip():
        return Split()
    return quoted(_split_call(build_split_messages(text, operations, agents, roles, catalogue)), text)


def _sentences(policy: str) -> list[str]:
    """The policy's sentences (and its lines, for a list), verbatim."""
    return [s for s in (p.strip() for p in re.split(r"(?<=[.!?])\s+|\n+", policy)) if s]


def _stem(word: str) -> str:
    """A crude stem, so "closed", "closes" and "close" are one word to the fallback's match."""
    for suffix in ("ing", "ed", "es", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            word = word[: -len(suffix)]
            break
    return word[:-1] if word.endswith("e") and len(word) > 3 else word


def _words(text: str) -> set[str]:
    return {_stem(w) for w in re.findall(r"\w+", text.lower())}


def _verbatim(clause: str, policy: str) -> str | None:
    """The clause as the policy writes it, when it is a verbatim substring of the policy; a
    difference of whitespace alone (a line break the model wrote as a space) still matches, and
    the policy's own characters are kept."""
    words = clause.split()
    if not words:
        return None
    found = re.search(r"\s+".join(map(re.escape, words)), policy)
    return found.group(0) if found else None


def _sentence_of(clause: str, policy: str) -> str | None:
    """The policy's sentence the clause comes from: the one sharing most of its words, a word the
    fewer sentences hold weighing the more; None when no sentence shares any."""
    want = _words(clause)
    sentences = [(s, _words(s)) for s in _sentences(policy)]
    held = {w: sum(w in words for _, words in sentences) for w in want}

    def score(words: set[str]) -> float:
        return sum(1 / held[w] for w in want & words)

    best = max(sentences, key=lambda s: score(s[1]), default=None)
    return best[0] if best is not None and score(best[1]) > 0 else None


def quoted(found: Split, policy: str) -> Split:
    """Each rule's text checked against the policy: kept when it is a verbatim clause of it,
    otherwise replaced by the whole sentence it comes from, and marked ``whole_sentence``; never
    a paraphrase. A rule whose text comes from no sentence of the policy is moved to unmatched."""
    out = Split(unmatched=list(found.unmatched))

    def quote(rule: RoleRule | DataRule) -> RoleRule | DataRule | None:
        clause = _verbatim(rule.text, policy)
        if clause is not None:
            return rule.model_copy(update={"text": clause, "whole_sentence": False})
        sentence = _sentence_of(rule.text, policy)
        if sentence is None:
            out.unmatched.append(rule.text)
            return None
        return rule.model_copy(update={"text": sentence, "whole_sentence": True})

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
