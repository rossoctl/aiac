"""The split's prompt: the static instructions in the SYSTEM message, the facts (operations,
agents, roles, dg's catalogue) and the policy text in the HUMAN message."""

from __future__ import annotations

import json
from collections.abc import Mapping

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage

INSTRUCTIONS = """You split a company security policy into rules a policy decision point enforces on an AI agent's tool calls.

A role rule says who may make some operations: for a call that is one of its operations (every operation, when it lists none) through one of its agents (every agent, when it lists none), the person who asked must hold one of its roles.
- "Developers and testers may read issues, comment on them and label them" is one role rule: the operations that read issues, comment on issues and label issues; no agents; roles developer and tester.
- "Only testers close an issue" is one role rule: the close operation; roles tester.
- "The QA sign-off agent is used by testers only" is one role rule: no operations; the agent whose name or description matches; roles tester.
Use only the operation names, agent names and role names given below, exactly as written. A sentence that names a role not given is unmatched.

A data rule says which data may go where. Map it onto the data governance catalogue rules below that express it, by id. A data sentence no catalogue rule expresses is unmatched.

A rule's text is the exact clause of the policy that states that rule, copied character for character: a verbatim substring of the policy, as short as still makes sense on its own. Never paraphrase, reorder, fix or complete it.
- When a sentence states two things joined by "and" or ";", each rule takes its own clause. "Only testers close an issue, and the QA sign-off agent is used by testers only." is two role rules: one with the text "Only testers close an issue", one with the text "the QA sign-off agent is used by testers only.".
- A rule that needs the whole sentence to make sense keeps the whole sentence.
Every part of the policy ends up in exactly one rule or, verbatim, in unmatched."""  # noqa: E501


def build_split_messages(
    text: str,
    operations: Mapping[str, str],
    agents: Mapping[str, str],
    roles: list[str],
    catalogue: Mapping[str, Mapping[str, str]],
) -> list[BaseMessage]:
    """The two messages of the split's LLM pass. The catalogue is listed as ``{id, **fields}``."""
    facts = {
        "operations": dict(operations),
        "agents": dict(agents),
        "roles": list(roles),
        "data_governance_catalogue": [{"id": rule_id, **fields} for rule_id, fields in catalogue.items()],
    }
    return [
        SystemMessage(content=INSTRUCTIONS),
        HumanMessage(content=f"Facts:\n{json.dumps(facts, indent=1)}\n\nPolicy:\n{text}"),
    ]
