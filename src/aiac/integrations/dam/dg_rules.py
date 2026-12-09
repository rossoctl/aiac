"""The data rules of a policy version, written to dg: the company security policy's and each Agent's.

The split (``sentry.policy_split``) writes each data sentence as rules of dg's own rule
format (lab-data-governance ``docs/policy-text-rules.md``), each quoting its sentence, and reports
the sentences it could not write (``unclear``). The integration writes them to dg's API as one
write per policy version and scope:

- the company security policy's: ``PUT /risk/rules/written/organisation``;
- an Agent's own policy's: ``PUT /risk/rules/written/agents/{agent}``, scoped to that Agent.

**The agent dg names.** dg matches a rule's ``processing_agents`` and ``unless.processing_agents``
against the processing agent of each call, which Sentry's data check sends as the Agent's DAM id
(``agent-<16 hex>``, ``lineage.self.id``). The split names agents by their DAM names, as the policy
text does; each write gives them by id instead: an Agent's own scope is its id, and an exception
naming an agent names every Agent with Sentry on of that name. The id is unique, never changes
when the Agent is renamed, and is a name dg takes; a DAM name is none of these.

**All or none.** dg checks and compiles a whole write before it changes anything: a write it
refuses (422, with every reason) or cannot publish (502) is logged (``dg-rules-refused``,
``dg-rules-not-published``) and the rules in force stay as they were. The same write is not sent
again before the retry period. A write is sent only when dg does not hold it already (a restart of
either side, a new version, or dg's database reset).
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

# The split is sentry's (s-and-p-team/sentry#14). Read from sentry.policy_split itself, not aiac's
# re-export, so a patch on sentry's module reaches this code.
import sentry.policy_split as company_policy

from .clients import DamError, DgApi
from .log import log

WRITER = "sentry"
COMPANY_POLICY = "Company security policy"
AGENT_POLICY = "Agent policy"


def ids_by_name(enforcing: dict) -> dict[str, list[str]]:
    """The ids of the Agents with Sentry on, by their DAM name."""
    out: dict[str, list[str]] = {}
    for agent_id, agent in sorted(enforcing.items()):
        out.setdefault(agent["name"], []).append(agent_id)
    return out


def _for_dg(rule: dict, ids: dict[str, list[str]], agent_id: str | None) -> dict:
    """One rule of the split as dg takes it: its agents by id."""
    out = json.loads(json.dumps(rule))
    if agent_id is not None:
        out["processing_agents"] = [{"agent_name": agent_id}]
    else:
        out.pop("processing_agents", None)
    unless = out.get("unless") or {}
    if unless.get("processing_agents"):
        named = []
        for name in unless["processing_agents"]:
            for i in ids.get(name, [name]):
                if i not in named:
                    named.append(i)
        unless["processing_agents"] = named
    return out


def write_body(found: company_policy.Split, version: int, ids: dict[str, list[str]],
               agent_id: str | None = None) -> dict:
    """The split's data rules and unclear sentences as dg's write of one policy version: the
    company's, or with ``agent_id`` that Agent's. A split saved before rules were written from
    text (``{text, dg_rules}``) has no rule dg takes, and writes none."""
    rules = [_for_dg(r, ids, agent_id) for r in found.data_rules if "source_text" in r]
    unclear = [{"text": u.text.strip(), "reason": u.reason.strip()} for u in found.unclear
               if u.text.strip() and u.reason.strip()]
    return {
        "policy": {"name": COMPANY_POLICY if agent_id is None else AGENT_POLICY, "version": str(version)},
        "scope": {"kind": "organisation"} if agent_id is None else {"kind": "agent", "processing_agents": [agent_id]},
        "writer": WRITER,
        "rules": rules,
        "unclear": unclear,
    }


def _canonical(body: dict) -> str:
    return json.dumps({k: body.get(k) for k in ("policy", "scope", "writer", "rules", "unclear")}, sort_keys=True)


def write_rules(dg: DgApi, body: dict, entry: dict, agent_id: str | None = None,
                retry_seconds: float = 60.0) -> bool:
    """Write the version's data rules to dg unless it holds them already. Returns whether dg holds
    them afterwards. A refusal (422) or a failed publish (502) is logged, leaves dg's rules as they
    were, and is not sent again before ``retry_seconds`` (``entry["dg_failed"]``, in memory only).
    Raises when dg cannot be reached, or answers anything else."""
    scope = {} if agent_id is None else {"agent": agent_id}
    held = dg.written(agent_id)
    if held is not None and _canonical(held) == _canonical(body):
        entry.pop("dg_failed", None)
        return True
    digest = hashlib.sha256(_canonical(body).encode()).hexdigest()[:16]
    failed = entry.get("dg_failed") or {}
    if failed.get("digest") == digest and time.time() - failed.get("at", 0) < retry_seconds:
        return False
    try:
        dg.put_written(body, agent_id)
    except DamError as err:
        if err.status not in (422, 502):
            raise
        entry["dg_failed"] = {"digest": digest, "at": time.time()}
        event = "dg-rules-refused" if err.status == 422 else "dg-rules-not-published"
        log(event, **scope, version=body["policy"]["version"], rules=len(body["rules"]),
            errors=err.errors or [err.message])
        return False
    entry.pop("dg_failed", None)
    log("dg-rules-written", **scope, version=body["policy"]["version"], rules=len(body["rules"]),
        unclear=[u["text"] for u in body["unclear"]],
        reason="missing" if held is None else "split" if held.get("policy") != body["policy"] else "changed")
    return True


def old_split(split: dict[str, Any]) -> bool:
    """A split saved before rules were written from text: its data rules are ``{text, dg_rules}``,
    which dg does not take, so it is split again."""
    return any("dg_rules" in r for r in split.get("data_rules") or [])
