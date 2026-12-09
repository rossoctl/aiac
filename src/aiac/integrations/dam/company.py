"""The company step: the company security policy an operator writes in DAM, kept current as rules.

The policy is read from DAM's internal Sentry API and split once per version into role rules and
data rules (Sentry's policy split, ``sentry.policy_split``). The role rules, who may do what, go to DAM as its
company rules (``PUT /internal/sentry/company-rules``), which DAM's own policy decides every call
from; they are written again whenever DAM does not hold them. The data rules, which data may go
where, never go to DAM: they go to dg, Sentry's data governance component, in dg's own rule format
with the sentences the split could not write (``dg_rules``: ``PUT
/risk/rules/written/organisation``), and dg enforces them on each call DAM's gate asks Sentry's
data check about. They are written again whenever dg does not hold them.

The split is matched against the realm's roles, read through aiac's identity-provider layer
(``aiac.idp.realm_roles.RealmRoles``), against dg's rule catalogue, read from dg's API, and against
dg's rule vocabulary (its schema and entity list), read from a path or a URL (by default dg's
``GET /risk/rules/schema`` and ``GET /risk/rules/entity-types``).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

# The split is sentry's (s-and-p-team/sentry#14). Read from sentry.policy_split itself, not aiac's
# re-export, so a patch on sentry's module reaches this code.
import sentry.policy_split as company_policy

from aiac.idp.realm_roles import RealmRoles
from aiac.shared.secrets import Secret

from . import dg_rules
from .clients import DamApi, DamError, DgApi
from .log import log
from .onboarding import scopes_of
from .state import StateStore

# The code that splits the company policy, sentry's ``sentry.policy_split`` (the installed package's
# modules, not aiac's re-export stubs): a change to it splits the policy again.
RENDER_COMPANY = "".join(p.read_text() for p in sorted(Path(company_policy.__file__).parent.glob("*.py")))


def company_operations(connections: list[dict]) -> tuple[dict[str, str], dict[str, list[dict]]]:
    """The operations the company policy is split against, from the Connections the agents with
    Sentry on hold, as DAM lists them: ``<connection name>.<tool>`` (``.<operation>`` for a tool DAM
    decides per operation) with its description; and, for each name, the {host, tool, operation} it
    is on each host a Connection of that name reaches. A Connection whose tools DAM has not read yet
    adds none."""
    ops: dict[str, str] = {}
    where: dict[str, list[dict]] = {}
    for conn in sorted(connections, key=lambda c: (c.get("name") or "", c.get("host") or "", c["connection"])):
        if conn.get("tools") is None or not conn.get("name"):
            continue
        for scope, meta in sorted(scopes_of(conn).items()):
            name = f"{conn['name']}.{scope}"
            ops.setdefault(name, meta["description"])
            tool, _, operation = scope.partition(".")
            target = {"host": conn.get("host"), "tool": tool, "operation": operation or None}
            if target not in where.setdefault(name, []):
                where[name].append(target)
    return ops, where


def dam_company_rules(found: company_policy.Split, names: dict[str, str],
                      where: dict[str, list[dict]]) -> list[dict]:
    """The split's access-control rules (its role rules) as DAM's company rules: each sentence, its
    kind (grant or restrict), the operations it covers ({host, tool, operation} on each Connection's
    own host, operation None for the whole tool), the agents it covers by id, and its roles. Data
    rules never go to DAM: they go to the data check."""
    out = []
    for rule in found.role_rules:
        out.append({"text": rule.text, "kind": rule.kind, "operations": rule_operations(rule, where),
                    "agents": sorted(names[a] for a in rule.agents if a in names), "roles": sorted(rule.roles)})
    return out


def rule_operations(rule: company_policy.RoleRule, where: dict[str, list[dict]]) -> list[dict]:
    """The {host, tool, operation} a role rule covers, on each Connection's own host; none listed:
    every operation."""
    return [target for name in sorted(rule.operations) for target in where.get(name, [])]


def comparable_operations(rule: dict) -> list:
    return sorted((o["host"], o["tool"], o["operation"] or "") for o in rule["operations"])


def _comparable(rules: list[dict]) -> list:
    """Company rules in an order-free form, to tell whether DAM holds what Sentry would write (a
    rule DAM holds with no kind, written before rules had one, is not)."""
    return [[r["text"], r.get("kind"), comparable_operations(r),
             sorted(a["id"] if isinstance(a, dict) else a for a in r["agents"]), sorted(r["roles"])]
            for r in rules]


def write_company_rules(dam: DamApi, policy: dict, rules: list[dict]) -> bool:
    """Write the version's company rules to DAM unless DAM holds them already. Returns whether DAM
    holds them afterwards; a stale version (the operator saved again) is left to the next loop.
    Before any policy is saved (version 0) DAM has no version to hold rules for, and none to write."""
    if policy["version"] == 0 and not rules:
        return True
    if policy.get("rulesVersion") == policy["version"] and _comparable(policy.get("rules") or []) == _comparable(rules):
        return True
    try:
        answer = dam.put_company_rules(policy["version"], rules)
    except DamError as err:
        if err.status == 409:
            log("company-rules-stale", version=policy["version"])
            return False
        raise
    log("company-rules-written", version=policy["version"], rules=answer.get("written"),
        reason="split" if policy.get("rulesVersion") != policy["version"] else "missing or changed in DAM")
    return True


class DgCatalogue:
    """dg, as the split reads it: its rule catalogue, from dg's API (``company_policy.fetch_dg_catalogue``),
    and its rule vocabulary, its schema and entity list, each from a path or a URL
    (``company_policy.fetch_dg_vocabulary``)."""

    def __init__(self, base_url: str, token: Secret | None = None, schema_source: str = "",
                 entities_source: str = "") -> None:
        self.base_url = base_url
        self._token = token
        self.schema_source = schema_source
        self.entities_source = entities_source

    def __repr__(self) -> str:
        return f"DgCatalogue({self.base_url!r}, {self.schema_source!r}, {self.entities_source!r})"

    def _bearer(self) -> str | None:
        return (self._token.value() if self._token is not None else "") or None

    def fetch(self) -> dict:
        return company_policy.fetch_dg_catalogue(self.base_url, token=self._bearer())

    def vocabulary(self) -> company_policy.DgVocabulary:
        return company_policy.fetch_dg_vocabulary(self.schema_source, self.entities_source, token=self._bearer())


def company_step(store: StateStore, roles: RealmRoles, catalogue: DgCatalogue, state: dict,
                 connections: list[dict], enforcing: dict, dam: DamApi, dg: DgApi,
                 retry_seconds: float = 60.0) -> dict:
    """Keep the company rules current. A new policy version is split once (one LLM pass). Its
    access-control rules are written to DAM, which decides every call from them, and its data rules
    to dg, which decides each call's data; each is written again, with no LLM, whenever its holder
    does not hold it. While a version is being split, or when it could not be (the split failed,
    or dg's catalogue could not be read), and when dg refuses a write, DAM and dg keep the earlier
    version's rules. The operations are those of the Connections the agents with Sentry on hold
    (``connections``, as DAM lists them); a change to them splits the policy again."""
    policy = dam.company_policy()
    names = {a["name"]: i for i, a in enforcing.items()}
    ops, where = company_operations(connections)
    material = hashlib.sha256(json.dumps([policy["text"], sorted(names), sorted(ops.items()),
                                          RENDER_COMPANY]).encode()).hexdigest()[:16]
    if state.get("material") != material or dg_rules.old_split(state.get("split") or {}):
        log("company-policy-splitting", version=policy["version"], chars=len(policy["text"]))
        agents = {a["name"]: a["description"] for a in enforcing.values()}
        realm_roles = roles.role_names()
        try:
            catalogue_rules = catalogue.fetch()
            found = company_policy.split(policy["text"], ops, agents, realm_roles, catalogue_rules,
                                         catalogue.vocabulary(), policy_version=str(policy["version"]))
        except Exception as err:  # noqa: BLE001 - dg unreachable or a failed split: the earlier rules hold
            log("company-policy-failed", version=policy["version"], error=type(err).__name__, detail=str(err)[:300])
            return state
        found = company_policy.checked(found, ops, agents, realm_roles)
        state = {"material": material, "version": policy["version"], "split": found.model_dump()}
        store.save_company(state)
        log("company-policy-split", version=policy["version"], role_rules=len(found.role_rules),
            data_rules=len(found.data_rules), unmatched=found.unmatched,
            unclear=[u.model_dump() for u in found.unclear])
    if state.get("version") != policy["version"]:
        state = {**state, "version": policy["version"]}  # the same text saved again: the split holds
        store.save_company({k: v for k, v in state.items() if k != "dg_failed"})
    found = company_policy.Split.model_validate(state["split"])
    write_company_rules(dam, policy, dam_company_rules(found, names, where))
    dg_rules.write_rules(dg, dg_rules.write_body(found, state["version"], dg_rules.ids_by_name(enforcing)), state,
                         retry_seconds=retry_seconds)
    return state
