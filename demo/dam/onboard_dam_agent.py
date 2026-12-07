"""Onboard a DAM agent with aiac: description -> per-MCP-tool ALLOW/DENY.

The DAM counterpart of aiac's UC1 role path. DAM has no Keycloak roles or
AuthBridge sidecars, so this adapter builds aiac's own typed inputs from DAM
facts and calls aiac's unmodified Policy Rules Builder:

- Role: the DAM agent (Agent CR ``spec.name`` / ``spec.description``), kind AGENT.
- Scopes: one per tool of an MCP Connection the agent holds, as DAM read them from the
  server, named ``<connection name>.<tool>``, with the tool's own description; for a tool
  DAM decides per operation, one per operation DAM names, ``<connection name>.<tool>.<operation>``.
- Policy: the organisation policy in ``AIAC_POLICY_FILE`` (demo/dam/policy.md).

The PRB's rules become a decision document: one entry per tool (per operation for a tool such
as ``issue_write``), allow or deny, with the reason, which is the description's own words quoted
verbatim. A tool no rule mentions is denied. The controller (``controller.py``) writes the
decisions to DAM as the tool rules of each of the agent's MCP Connections; nothing here renders Rego or
talks to an OPA.

Usage (from the aiac repo root, LLM_BASE_URL / LLM_MODEL / LLM_API_KEY set):
  .venv/bin/python demo/dam/onboard_dam_agent.py --agent-json agent.json \
      --connection-json connection.json --out decisions.json

``connection.json`` is one entry of ``connections`` from DAM's
``GET /internal/sentry/agents/{agentId}/tool-rules``: its name, host, the tools DAM
read from the server (``[{name, readOnly, description?}]``) and their operations.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_agent(path: Path) -> dict:
    """An Agent CR as JSON (``kubectl get agents.agent-platform.ai <id> -o json``)."""
    return load_agent_cr(json.loads(path.read_text()))


_NEGATION = re.compile(r"\b(never|not|no|without|only|must not|cannot)\b", re.IGNORECASE)

# The longest reason DAM keeps for a rule.
REASON_LIMIT = 1000


def sentences(description: str) -> list[str]:
    """The description's sentences, as written."""
    return [x.strip() for x in re.split(r"(?<=[.!?])\s+", description.strip()) if x.strip(" .!?")]


def is_limit(sentence: str) -> bool:
    """A sentence that says what the agent does not do. "Closes the issue as completed, or as
    not planned" names a GitHub close reason, not a limit."""
    return bool(_NEGATION.search(re.sub(r"\bnot planned\b", "", sentence, flags=re.IGNORECASE)))


_GENERIC_TOOL_WORDS = {"get", "list", "read", "write", "search", "create", "update", "delete", "add", "to", "and", "or"}


def speaking_of(tool: str, said: list[str]) -> list[str]:
    """The sentences that speak of what the tool does (``add_issue_comment`` -> the sentences
    about commenting, ``issue_write.close`` -> the sentences about closing)."""
    words = [w for w in re.split(r"[_.]", tool.lower()) if w not in _GENERIC_TOOL_WORDS and len(w) > 2]
    words = [w.rstrip("s") for w in words if w not in {"issue", "issues"}]
    return [x for x in said if any(w in x.lower() for w in words)]


def granting_sentence(tool: str, description: str) -> str:
    """The first description sentence that speaks of what the tool does, verbatim; empty when no
    sentence names it."""
    found = speaking_of(tool, sentences(description))
    return found[0] if found else ""


def _quote(text: str) -> str:
    """The description's words as DAM keeps a reason: trimmed, whitespace collapsed, capped."""
    return " ".join(text.split())[:REASON_LIMIT].strip()


def reason_for(tool: str, effect: str, basis: str, description: str) -> str:
    """The reason a decision is kept with: the description's own words, quoted verbatim, which
    DAM shows as coming from the Agent's description. For an allow, the sentence that grants the
    tool; for a deny, the limit sentences that speak of it, else the sentences that say what the
    agent does, since the tool is not among them (a limit about another tool is never its
    reason); the description itself when it says nothing else. Never a paraphrase, never the
    mechanism that derived the decision."""
    said = sentences(description)
    limits = [x for x in said if is_limit(x)]
    job = [x for x in said if not is_limit(x)]
    if effect == "allow":
        chosen = speaking_of(tool, said)[:1] or job
    else:
        chosen = speaking_of(tool, limits) or job
    return _quote(" ".join(chosen) or description)


def load_agent_cr(cr: dict) -> dict:
    """The facts aiac reasons from, out of an Agent CR."""
    spec = cr.get("spec", {})
    return {
        "id": cr["metadata"]["name"],
        "name": spec.get("name") or cr["metadata"]["name"],
        "description": (spec.get("description") or "").strip(),
    }


def operation_description(tool: str, operation: str, given: str = "") -> str:
    """An operation's description: the one DAM gives, else a short generic one."""
    return given.strip() or f"{operation} through {tool}"


def scopes_of(connection: dict) -> dict:
    """What aiac decides on one of DAM's MCP Connections: each tool the server lists, with its own
    description (empty when the server gives none) and its read-only flag, or, for a tool DAM decides
    per operation (``issue_write`` closes, assigns and edits), each operation DAM names, as
    ``<tool>.<operation>``. DAM's gate reads the same names from a call's arguments, so a description
    decides a close apart from an assignment. Nothing when DAM has not read the server's tools."""
    dam_ops = connection.get("operations") or {}
    out: dict = {}
    for tool in connection.get("tools") or []:
        name = tool["name"]
        meta = {"description": (tool.get("description") or "").strip(), "readOnlyHint": bool(tool.get("readOnly"))}
        ops = dam_ops.get(name) or []
        if not ops:
            out[name] = meta
            continue
        given = ops if isinstance(ops, dict) else {op: "" for op in ops}
        for op, what in given.items():
            out[f"{name}.{op}"] = {**meta, "description": operation_description(name, op, what or "")}
    return out


def decide(agent: dict, connection: dict) -> dict:
    """Run aiac's Policy Rules Builder for one agent on one of DAM's MCP Connections (its name,
    host, tools and operations, as DAM's internal Sentry API lists them) and return its decision
    document. Scopes are named ``<connection name>.<tool>``.

    ``AIAC_POLICY_FILE`` must name the organisation policy. A tool no rule mentions is denied.
    """
    from aiac.agent.policy_rules_builder.graph import build_role_rules
    from aiac.idp.configuration.models import Role, RoleKind, Scope
    from aiac.policy.model.models import RuleEffect

    role = Role(
        id=agent["id"],
        name=agent["name"],
        description=agent["description"],
        composite=False,
        kind=RoleKind.AGENT,
        actorIds=[agent["id"]],
    )
    prefix = f"{connection['name']}."
    tools = scopes_of(connection)
    scopes = [
        Scope(id=prefix + name, name=prefix + name, description=meta["description"])
        for name, meta in sorted(tools.items())
    ]
    rules = build_role_rules(role, scopes) if scopes else []

    effect: dict[str, str] = {}
    for rule in rules:
        tool = rule.scope.name.removeprefix(prefix)
        if tool not in tools:
            continue
        # deny-overrides, as in aiac's own policy model
        if rule.effect == RuleEffect.DENY or effect.get(tool) != "deny":
            effect[tool] = "deny" if rule.effect == RuleEffect.DENY else "allow"

    said = sentences(agent["description"])
    limits = [x for x in said if is_limit(x)]

    def entry(name: str) -> dict:
        eff = effect.get(name, "deny")
        basis = "rule" if name in effect else "no rule grants it"
        return {
            "effect": eff,
            "basis": basis,
            # A deny the description itself states (a limit sentence speaks of the tool), as
            # opposed to a tool the description simply does not name, which keeps no rule and
            # follows the owner's default. A limit says what the agent does not do to something
            # ("It never relabels issues"), so it never limits a tool that only reads.
            "limited": eff == "deny" and not tools[name].get("readOnlyHint") and bool(speaking_of(name, limits)),
            "reason": reason_for(name, eff, basis, agent["description"]),
            "readOnlyHint": tools[name].get("readOnlyHint"),
        }

    return {
        "agent": agent,
        "connection": connection["name"],
        "host": connection.get("host"),
        "policy_file": os.environ.get("AIAC_POLICY_FILE", ""),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "default": "deny",
        "tools": {name: entry(name) for name in sorted(tools)},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agent-json", type=Path, required=True)
    ap.add_argument("--connection-json", type=Path, required=True,
                    help="one MCP Connection as DAM's internal Sentry API lists it: name, host, tools, operations")
    ap.add_argument("--policy", type=Path, default=HERE / "policy.md")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    os.environ.setdefault("AIAC_POLICY_FILE", str(args.policy))
    agent = load_agent(args.agent_json)
    if not agent["description"]:
        print(f"agent {agent['name']} has no description: aiac has nothing to reason from", file=sys.stderr)
        return 2
    connection = json.loads(args.connection_json.read_text())
    if connection.get("tools") is None:
        print(f"DAM has not read the tools of {connection.get('name')} yet: nothing to decide", file=sys.stderr)
        return 2
    decisions = decide(agent, connection)
    tools = decisions["tools"]
    args.out.write_text(json.dumps(decisions, indent=1) + "\n")
    allowed = sorted(n for n, d in decisions["tools"].items() if d["effect"] == "allow")
    print(f"{agent['name']}: {len(allowed)} allowed, {len(tools) - len(allowed)} denied")
    print("allowed:", ", ".join(allowed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
