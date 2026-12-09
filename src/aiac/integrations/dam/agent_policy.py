"""The agent policy step: each Agent's own policy, written by its owner in DAM, kept current as rules
for that Agent alone.

For each Agent with Sentry on, its policy is read from DAM's internal Sentry API
(``GET /internal/sentry/agents/{id}/policy``) and split with the same component as the company
policy (``sentry.policy_split``), scoped to that one Agent: its operations are the tools and
operations of that Agent's own Connections, and the only agent it is given is that Agent, so a rule
naming any other is refused (``checked``), and its scope is that Agent's (``agent_scope``), which its
data rules carry. Each role rule is a grant or a restrict.

- Its access rules go to DAM (``PUT /internal/sentry/agents/{id}/policy-rules``, with the policy's
  version and each rule's text, kind, operations and roles), which decides that Agent's calls from
  them beside the company rules. A 409 stale version (the owner saved again) is left to the next
  loop.
- Its data rules go to dg (``PUT /risk/rules/written/agents/{id}``, ``dg_rules``), scoped to that
  Agent by its id, which dg enforces on that Agent's calls beside the company's.
- Before the owner saves a policy (version 0) nothing is written to DAM, and dg is given that
  Agent's empty data rules.

An Agent's policy is split again only when its text or version, the Agent's tools and operations or
the realm roles change (or the Agent's name and description, which the split is given, or the
split's own code). Each holder is written again, with no LLM, whenever it does not hold what the
split gives. The splits are kept in the state (``agent-policies.json``), so a restart splits
nothing again.

Fail closed, per Agent, as the company step: when an Agent's policy cannot be read or split (DAM
refusing, dg's catalogue unreadable, the LLM failing), DAM and dg keep that Agent's earlier rules,
the failure is logged (``agent-policy-failed``), and the split is tried again after the retry
period. One Agent's failure stops neither the other Agents nor the company step.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Protocol

# The split is sentry's (s-and-p-team/sentry#14). Read from sentry.policy_split itself, not aiac's
# re-export, so a patch on sentry's module reaches this code.
import sentry.policy_split as company_policy

from . import dg_rules
from .clients import DamApi, DamError, DgApi
from .company import RENDER_COMPANY, company_operations, comparable_operations, rule_operations
from .log import log


class _Roles(Protocol):
    def role_names(self) -> list[str]: ...


class _Catalogue(Protocol):
    def fetch(self) -> dict: ...

    def vocabulary(self) -> company_policy.DgVocabulary: ...


class _Store(Protocol):
    def save_agent_policies(self, policies: dict) -> None: ...


def dam_agent_rules(found: company_policy.Split, where: dict[str, list[dict]]) -> list[dict]:
    """The split's access rules (its role rules) as DAM's agent policy rules: each clause, its kind,
    the operations it covers on the Agent's own Connections ({host, tool, operation}; none: every
    operation of the Agent) and its roles. No rule names an Agent: it is scoped by the endpoint."""
    return [{"text": r.text, "kind": r.kind, "operations": rule_operations(r, where), "roles": sorted(r.roles)}
            for r in found.role_rules]


def _comparable(rules: list[dict]) -> list:
    """Agent policy rules in an order-free form, to tell whether DAM holds what Sentry would write."""
    return sorted([r["text"], r.get("kind"), comparable_operations(r), sorted(r["roles"])] for r in rules)


def write_agent_rules(dam: DamApi, agent_id: str, policy: dict, rules: list[dict]) -> bool:
    """Write the version's rules for the Agent to DAM unless DAM holds them already. Returns whether
    DAM holds them afterwards; a stale version (the owner saved again) is left to the next loop.
    Before the owner saves a policy (version 0) nothing is written."""
    if policy["version"] == 0:
        return True
    if policy.get("rulesVersion") == policy["version"] and _comparable(policy.get("rules") or []) == _comparable(rules):
        return True
    try:
        answer = dam.put_agent_policy_rules(agent_id, policy["version"], rules)
    except DamError as err:
        if err.status == 409:
            log("agent-policy-rules-stale", agent=agent_id, version=policy["version"])
            return False
        raise
    log("agent-policy-rules-written", agent=agent_id, version=policy["version"], rules=answer.get("written"),
        reason="split" if policy.get("rulesVersion") != policy["version"] else "missing or changed in DAM")
    return True


def material_of(agent: dict, policy: dict, ops: dict[str, str], roles: list[str]) -> str:
    """What an Agent's split depends on: its policy's text and version, its operations, the realm
    roles, the Agent's name and description, and the split's own code."""
    return hashlib.sha256(json.dumps([policy["text"], policy["version"], sorted(ops.items()), sorted(roles),
                                      agent["name"], agent["description"], RENDER_COMPANY]).encode()).hexdigest()[:16]


def agent_policy(agent_id: str, agent: dict, connections: list[dict], entry: dict, *, store: _Store,
                 policies: dict, roles: _Roles, catalogue: _Catalogue, dam: DamApi, dg: DgApi,
                 retry_seconds: float, ids: dict[str, list[str]] | None = None) -> None:
    """Keep one Agent's policy rules current: split it when what it depends on changed (one LLM
    pass, none for an empty policy), then write its access rules to DAM and its data rules to dg,
    each only when its holder does not hold them. Raises when DAM or dg cannot be reached; a failed
    split is logged and recorded in ``policies`` instead, and a write dg refuses is logged."""
    policy = dam.agent_policy(agent_id)
    ops, where = company_operations(connections)
    realm_roles = roles.role_names()
    material = material_of(agent, policy, ops, realm_roles)
    if entry.get("material") != material or dg_rules.old_split(entry.get("split") or {}):
        failed = entry.get("failed") or {}
        if failed.get("material") == material and time.time() - failed.get("at", 0) < retry_seconds:
            return  # the same split failed lately: the earlier rules hold until the retry period
        log("agent-policy-splitting", agent=agent_id, version=policy["version"], chars=len(policy["text"]))
        agents = {agent["name"]: agent["description"]}
        try:
            # An empty policy (version 0 among them) is no rules: no split, no LLM, no catalogue.
            if policy["text"].strip():
                found = company_policy.split(policy["text"], ops, agents, realm_roles, catalogue.fetch(),
                                             catalogue.vocabulary(), company_policy.agent_scope(agent["name"]),
                                             policy_version=str(policy["version"]))
            else:
                found = company_policy.Split()
        except Exception as err:  # noqa: BLE001 - dg unreachable or a failed split: the earlier rules hold
            policies[agent_id] = {**entry, "failed": {"material": material, "at": time.time()}}
            store.save_agent_policies(policies)
            log("agent-policy-failed", agent=agent_id, version=policy["version"], error=type(err).__name__,
                detail=str(err)[:300])
            return
        found = company_policy.checked(found, ops, agents, realm_roles)
        entry = {"material": material, "version": policy["version"], "split": found.model_dump()}
        policies[agent_id] = entry
        store.save_agent_policies(policies)
        log("agent-policy-split", agent=agent_id, version=policy["version"], role_rules=len(found.role_rules),
            data_rules=len(found.data_rules), unmatched=found.unmatched,
            unclear=[u.model_dump() for u in found.unclear])
    found = company_policy.Split.model_validate(entry["split"])
    write_agent_rules(dam, agent_id, policy, dam_agent_rules(found, where))
    dg_rules.write_rules(dg, dg_rules.write_body(found, entry["version"], ids or {}, agent_id=agent_id),
                         policies.setdefault(agent_id, entry), agent_id=agent_id, retry_seconds=retry_seconds)


def agent_policy_step(store: _Store, roles: _Roles, catalogue: _Catalogue, policies: dict, enforcing: dict,
                      seen: dict, dam: DamApi, dg: DgApi, retry_seconds: float = 60.0) -> dict:
    """Keep every Agent's policy rules current, one Agent at a time, in isolation: one Agent's
    failure is logged (``agent-policy-failed``) and the others go on. ``enforcing`` is the Agents
    with Sentry on, ``seen`` their Connections as DAM last listed them (an Agent whose Connections
    could not be read is left for the next loop) and ``policies`` the state, updated in place: an
    Agent no longer enforcing is dropped from it. Returns ``policies``."""
    gone = sorted(set(policies) - set(enforcing))
    for agent_id in gone:
        policies.pop(agent_id)
    if gone:
        store.save_agent_policies(policies)
    ids = dg_rules.ids_by_name(enforcing)
    for agent_id, agent in sorted(enforcing.items()):
        if agent_id not in seen:
            continue
        try:
            agent_policy(agent_id, agent, seen[agent_id], policies.get(agent_id) or {}, store=store,
                         policies=policies, roles=roles, catalogue=catalogue, dam=dam, dg=dg,
                         retry_seconds=retry_seconds, ids=ids)
        except Exception as err:  # noqa: BLE001 - DAM, the IdP or dg: retried next loop
            log("agent-policy-failed", agent=agent_id, error=type(err).__name__, detail=str(err)[:300])
    return policies
