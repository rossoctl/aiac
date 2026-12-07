"""Automatic aiac onboarding for DAM agents (Sentry's aiac component).

Watches DAM's Agent resources. Every agent with Sentry on (``spec.sentry: true``
on its CR) gets a decision per MCP tool, per operation for a tool DAM decides per
operation (``issue_write``: ``close``, ``assign``, ...), from aiac's Policy Rules
Builder, derived from the agent's own description and the organisation policy
(``AIAC_POLICY_FILE``). The onboarder reads the agent's MCP Connections from
DAM's internal Sentry API, each with its name, its host, the tools DAM read from
the server (with their descriptions and read-only flags) and the operations DAM
names for them. For every Connection, on any host, it writes the decisions back
to DAM as that Connection's tool rules: ``allow`` or ``block``,
each with its reason, the description's own words quoted verbatim. DAM keeps
the owner's rules and remembered answers and rewrites only the rules that come
from the description, so the onboarder sends its full set every time. No Rego is
generated, and DAM's own policy decides every call.

A Connection whose tools DAM has not read yet is skipped until it has. An agent
is onboarded again when its name, its description, its Connections, the tools
and operations DAM lists for them, the policy or the code that renders its
reasons changes, so a tool the server adds is decided at the next onboarding. A
failed onboarding (no description, a PRB failure, or DAM refusing a call) is
retried after ``RETRY_SECONDS``. An agent deleted or turned off is dropped from
the state; DAM removes its rules with its grants. The decided set is kept in a
ConfigMap, so a restart does not onboard again.

It also keeps the company security policy's rules current. The policy an
operator writes in DAM is read from DAM's internal Sentry API and split once per
version into role rules and data rules (aiac's ``aiac.agent.company_policy``). The role rules,
who may do what, go to DAM as its company rules (``PUT .../company-rules``),
which DAM's own policy decides every call from; they are written again whenever
DAM does not hold them. The data rules, which data may go where, never go to
DAM: they go to Sentry's data check (``PUT /v1/data-rules`` at ``DATA_CHECK_URL``,
with ``DATA_RULES_TOKEN``), which DAM's gate asks about each call's data and which
holds them in memory, so they are written again whenever it does not hold them,
as after a restart.

An agent's description rules are written again, with no LLM, when DAM no longer
holds what the last write left there (a change of a Connection's tool mode
clears them on purpose), from the rules already decided.

Standard library only (beyond aiac itself): the Kubernetes API is read with the
pod's ServiceAccount token, DAM with ``SENTRY_SERVICE_TOKEN``, the data check with
``DATA_RULES_TOKEN``.

Environment:
  AGENT_NAMESPACE (platform-agents), DATA_NAMESPACE (sentry-dam),
  DATA_CONFIGMAP (mcp-policy-data), DATA_CHECK_URL (http://127.0.0.1:9191), DATA_RULES_TOKEN,
  POLL_SECONDS (5), RETRY_SECONDS (60), AIAC_POLICY_FILE, LLM_BASE_URL, LLM_MODEL, LLM_API_KEY, DAM_API_URL,
  SENTRY_SERVICE_TOKEN, DG_RULES_FILE, KEYCLOAK_URL,
  KEYCLOAK_REALM, KEYCLOAK_CLIENT_ID, KEYCLOAK_CLIENT_SECRET.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from aiac.agent import company_policy

sys.path.insert(0, str(Path(__file__).resolve().parent))
from onboard_dam_agent import decide, load_agent_cr, scopes_of  # noqa: E402

LOG = logging.getLogger("aiac-dam-onboarder")

AGENT_NAMESPACE = os.environ.get("AGENT_NAMESPACE", "platform-agents")
DATA_NAMESPACE = os.environ.get("DATA_NAMESPACE", "sentry-dam")
DATA_CONFIGMAP = os.environ.get("DATA_CONFIGMAP", "mcp-policy-data")
# Sentry's data check, which holds the company policy's data rules.
DATA_CHECK_URL = os.environ.get("DATA_CHECK_URL", "http://127.0.0.1:9191").rstrip("/")
# The token the data check takes for its data rules. Never logged.
DATA_RULES_TOKEN = os.environ.get("DATA_RULES_TOKEN", "")
POLL_SECONDS = float(os.environ.get("POLL_SECONDS", "5"))
RETRY_SECONDS = float(os.environ.get("RETRY_SECONDS", "60"))
POLICY_FILE = Path(os.environ.get("AIAC_POLICY_FILE", Path(__file__).resolve().parent / "policy.md"))
# DAM's internal Sentry API: tool rules and the company security policy.
DAM_API_URL = os.environ.get("DAM_API_URL", "").rstrip("/")
# The token of DAM's internal Sentry API. Never logged.
SENTRY_SERVICE_TOKEN = os.environ.get("SENTRY_SERVICE_TOKEN", "")
# At most this many rules in one write to DAM.
MAX_RULES = 500
DG_RULES_FILE = os.environ.get("DG_RULES_FILE", "/dg/rules_source.json")

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = "https://kubernetes.default.svc"


def log(event: str, **fields: Any) -> None:
    LOG.info(json.dumps({"event": event, **fields}))


class Kube:
    """The few Kubernetes API calls the onboarder makes, with the pod's ServiceAccount."""

    def __init__(self) -> None:
        self.ctx = ssl.create_default_context(cafile=str(SA_DIR / "ca.crt"))

    def _call(self, method: str, path: str, body: Any = None, content_type: str = "application/json") -> Any:
        token = (SA_DIR / "token").read_text().strip()
        request = urllib.request.Request(
            API + path,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"authorization": f"Bearer {token}", "content-type": content_type, "accept": "application/json"},
        )
        with urllib.request.urlopen(request, context=self.ctx, timeout=15) as response:
            return json.load(response)

    def agents(self) -> list[dict]:
        return self._call("GET", f"/apis/agent-platform.ai/v1/namespaces/{AGENT_NAMESPACE}/agents")["items"]

    def load_data(self) -> dict:
        try:
            cm = self._call("GET", f"/api/v1/namespaces/{DATA_NAMESPACE}/configmaps/{DATA_CONFIGMAP}")
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return {}
            raise
        raw = (cm.get("data") or {}).get("data.json") or "{}"
        return json.loads(raw).get("dam", {}).get("agents", {})

    def save_data(self, agents: dict) -> None:
        decided = {k: v for k, v in agents.items() if v.get("status") == "decided"}
        doc = json.dumps({"dam": {"agents": decided}}, indent=1, sort_keys=True)
        self._patch_data({"data.json": doc})

    def load_company(self) -> dict:
        """The last company policy split (its version, text hash and split), so a restart does
        not split the same version again."""
        try:
            cm = self._call("GET", f"/api/v1/namespaces/{DATA_NAMESPACE}/configmaps/{DATA_CONFIGMAP}")
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return {}
            raise
        return json.loads((cm.get("data") or {}).get("company.json") or "{}")

    def save_company(self, company: dict) -> None:
        self._patch_data({"company.json": json.dumps(company, indent=1, sort_keys=True)})

    def _patch_data(self, data: dict) -> None:
        self._call(
            "PATCH",
            f"/api/v1/namespaces/{DATA_NAMESPACE}/configmaps/{DATA_CONFIGMAP}",
            {"data": data},
            content_type="application/merge-patch+json",
        )


# The code that renders each decision's reason: a change to it re-onboards every agent.
RENDER_CODE = (Path(__file__).resolve().parent / "onboard_dam_agent.py").read_text()


def fingerprint(agent: dict, policy: str, connections: list[dict]) -> str:
    """What the decision depends on: the agent, its Connections (name and host) with the tools DAM
    lists for them (name, description, read-only flag) and their operations, the policy and the code
    that renders the reasons."""
    held = sorted([c["connection"], c.get("name"), c.get("host"),
                   None if c.get("tools") is None else sorted(
                       [t["name"], t.get("description") or "", bool(t.get("readOnly"))] for t in c["tools"]),
                   {k: sorted(v) for k, v in (c.get("operations") or {}).items()}] for c in connections)
    material = json.dumps([agent["name"], agent["description"], policy, held, RENDER_CODE])
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def state_entry(agent: dict, status: str, fp: str, connections: dict | None = None, error: str | None = None) -> dict:
    """An agent's onboarding state: its status and fingerprint, and, once decided, each
    Connection's id, name, host and decided tools."""
    entry: dict[str, Any] = {"name": agent["name"], "status": status, "fingerprint": fp, "connections": connections or {}}
    if error:
        entry["error"] = error
        entry["failed_at"] = time.time()
    return entry


class DamError(Exception):
    """DAM, or the data check, answered a call with a non-2xx status."""

    def __init__(self, method: str, path: str, status: int, error: str = "", message: str = "") -> None:
        super().__init__(f"{method} {path}: {status} {error} {message}".strip())
        self.status, self.error, self.message = status, error, message


class JsonApi:
    """A JSON API with a bearer token; a non-2xx answer raises ``DamError``."""

    def __init__(self, base_url: str, token: str) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.base_url!r})"

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        request = urllib.request.Request(
            self.base_url + path,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"authorization": f"Bearer {self._token}", "content-type": "application/json",
                     "accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return json.load(response)
        except urllib.error.HTTPError as err:
            try:
                answer = json.loads(err.read() or b"{}")
            except ValueError:
                answer = {}
            answer = answer if isinstance(answer, dict) else {}
            raise DamError(method, path, err.code, str(answer.get("error") or ""),
                           str(answer.get("message") or "")[:300]) from None


class DamApi(JsonApi):
    """DAM's internal Sentry API: an agent's MCP Connections and their tool rules."""

    def connections(self, agent_id: str) -> list[dict]:
        """The agent's MCP Connections, each with its host, the tools DAM read from the server
        (None when it has not yet), their operations and the current rules."""
        quoted = urllib.parse.quote(agent_id, safe="")
        return self._call("GET", f"/internal/sentry/agents/{quoted}/tool-rules").get("connections") or []

    def put_rules(self, agent_id: str, connection_id: str, rules: list[dict]) -> dict:
        """Replace the description's rules of one Connection: {written, unchanged, removed, skipped}."""
        path = (f"/internal/sentry/agents/{urllib.parse.quote(agent_id, safe='')}"
                f"/connections/{urllib.parse.quote(connection_id, safe='')}/tool-rules")
        return self._call("PUT", path, {"rules": rules})

    def company_policy(self) -> dict:
        """The company security policy an operator wrote in DAM: {text, version, rulesVersion, rules}, where
        rules are the company rules DAM holds now, of version rulesVersion."""
        return self._call("GET", "/internal/sentry/company-policy")

    def put_company_rules(self, version: int, rules: list[dict]) -> dict:
        """Replace DAM's company rules with the access-control rules of one policy version: {version, written}.
        DAM answers 409 (stale-version) when the policy is no longer at that version."""
        return self._call("PUT", "/internal/sentry/company-rules", {"version": version, "rules": rules})


class DataCheckApi(JsonApi):
    """Sentry's data check: the company security policy's data rules it holds."""

    def data_rules(self) -> dict | None:
        """{version, rules} as the data check holds them, or None when it holds none yet."""
        try:
            return self._call("GET", "/v1/data-rules")
        except DamError as err:
            if err.status == 404:
                return None
            raise

    def put_data_rules(self, version: int, rules: list[dict]) -> dict:
        """Replace the data rules with those of one policy version: {version, rules}. 409 when the
        data check holds a newer version."""
        return self._call("PUT", "/v1/data-rules", {"version": version, "rules": rules})


class Keycloak:
    """The realm's roles, read with a confidential client's service account
    (``KEYCLOAK_URL``, ``KEYCLOAK_REALM``, ``KEYCLOAK_CLIENT_ID``, ``KEYCLOAK_CLIENT_SECRET``)."""

    def __init__(self) -> None:
        self.url = os.environ["KEYCLOAK_URL"].rstrip("/")
        self.realm = os.environ.get("KEYCLOAK_REALM", "platform")
        self.client_id = os.environ["KEYCLOAK_CLIENT_ID"]
        self.secret = os.environ["KEYCLOAK_CLIENT_SECRET"]

    def _token(self) -> str:
        body = urllib.parse.urlencode(
            {"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.secret}
        ).encode()
        url = f"{self.url}/realms/{self.realm}/protocol/openid-connect/token"
        with urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=10) as response:
            return json.load(response)["access_token"]

    def _get(self, token: str, path: str) -> Any:
        request = urllib.request.Request(
            f"{self.url}/admin/realms/{self.realm}{path}", headers={"authorization": f"Bearer {token}"}
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)

    def roles(self) -> list[str]:
        """The realm's roles a person can hold: Keycloak's own built-ins left out."""
        token = self._token()
        built_in = {"offline_access", "uma_authorization", f"default-roles-{self.realm}"}
        return sorted(r["name"] for r in self._get(token, "/roles") if r["name"] not in built_in)


def tool_rules(decided: dict) -> list[dict]:
    """The decisions as DAM's tool rules: an allow for each tool or operation the description
    grants, and a block only where the description itself limits it ("It never closes issues.").
    A tool or operation the description does not name gets no rule, so it follows the owner's
    default for its group (an operation, its tool's rule first)."""
    rules = []
    for name, t in sorted(decided["tools"].items()):
        if t["effect"] != "allow" and not t.get("limited", True):
            continue
        tool, _, operation = name.partition(".")
        rules.append({"tool": tool, "operation": operation or None,
                      "mode": "allow" if t["effect"] == "allow" else "block", "reason": t["reason"]})
    if len(rules) > MAX_RULES:
        raise ValueError(f"{len(rules)} rules, more than DAM takes in one write ({MAX_RULES})")
    for rule in rules:
        if not 1 <= len(rule["tool"]) <= 256 or not 1 <= len(rule["reason"]) <= 1000:
            raise ValueError(f"rule for {rule['tool']}.{rule['operation']} is out of DAM's bounds")
    return rules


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
    """The split's access-control rules (its role rules) as DAM's company rules: each sentence, the
    operations it covers ({host, tool, operation} on each Connection's own host, operation None for
    the whole tool), the agents it covers by id, and its roles. Data rules never go to DAM: they go
    to the data check."""
    out = []
    for rule in found.role_rules:
        operations = [target for name in sorted(rule.operations) for target in where.get(name, [])]
        out.append({"text": rule.text, "operations": operations,
                    "agents": sorted(names[a] for a in rule.agents if a in names), "roles": sorted(rule.roles)})
    return out


def _comparable(rules: list[dict]) -> list:
    """Company rules in an order-free form, to tell whether DAM holds what Sentry would write."""
    return [[r["text"], sorted((o["host"], o["tool"], o["operation"] or "") for o in r["operations"]),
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


def data_rules(found: company_policy.Split) -> list[dict]:
    """The split's data rules as the data check takes them: each sentence and the dg catalogue
    rules it maps onto."""
    return [{"text": r.text, "dg_rules": sorted(set(r.dg_rules))} for r in found.data_rules]


def write_data_rules(data_check: DataCheckApi, version: int, rules: list[dict]) -> bool:
    """Write the version's data rules to the data check unless it holds them already, as after its
    restart. Returns whether it holds them afterwards; a newer version it holds is left alone."""
    held = data_check.data_rules()
    if held is not None and held.get("version") == version and sorted(
            json.dumps(r, sort_keys=True) for r in held.get("rules") or []) == sorted(
            json.dumps(r, sort_keys=True) for r in rules):
        return True
    try:
        data_check.put_data_rules(version, rules)
    except DamError as err:
        if err.status == 409:
            log("data-rules-stale", version=version)
            return False
        raise
    log("data-rules-written", version=version, rules=len(rules),
        reason="missing" if held is None else "split" if held.get("version") != version else "changed")
    return True


def company_step(kube: Kube, keycloak: Keycloak, state: dict, connections: list[dict],
                 enforcing: dict, dam: DamApi, data_check: DataCheckApi) -> dict:
    """Keep the company rules current. A new policy version is split once (one LLM pass). Its
    access-control rules are written to DAM, which decides every call from them, and its data rules
    to the data check, which DAM's gate asks about each call's data; each is written again, with no
    LLM, whenever its holder does not hold it. While a version is being split, or when it could not
    be, DAM and the data check keep the earlier version's rules; a data check that holds none refuses
    every call it is asked about. The operations are those of the Connections the agents with
    Sentry on hold (``connections``, as DAM lists them); a change to them splits the policy again."""
    policy = dam.company_policy()
    names = {a["name"]: i for i, a in enforcing.items()}
    ops, where = company_operations(connections)
    material = hashlib.sha256(json.dumps([policy["text"], sorted(names), sorted(ops.items()),
                                          RENDER_COMPANY]).encode()).hexdigest()[:16]
    if state.get("material") != material:
        log("company-policy-splitting", version=policy["version"], chars=len(policy["text"]))
        agents = {a["name"]: a["description"] for a in enforcing.values()}
        roles = keycloak.roles()
        catalogue = company_policy.load_dg_catalogue(DG_RULES_FILE)
        try:
            found = company_policy.split(policy["text"], ops, agents, roles, catalogue)
        except Exception as err:  # noqa: BLE001 - a failed split keeps every covered call denied
            log("company-policy-failed", version=policy["version"], error=type(err).__name__, detail=str(err)[:300])
            return state
        found = company_policy.checked(found, ops, agents, roles, catalogue)
        state = {"material": material, "version": policy["version"], "split": found.model_dump()}
        kube.save_company(state)
        log("company-policy-split", version=policy["version"], role_rules=len(found.role_rules),
            data_rules=len(found.data_rules), unmatched=found.unmatched,
            whole_sentence=[r.text for r in found.role_rules + found.data_rules if r.whole_sentence])
    if state.get("version") != policy["version"]:
        state = {**state, "version": policy["version"]}  # the same text saved again: the split holds
        kube.save_company(state)
    found = company_policy.Split.model_validate(state["split"])
    write_company_rules(dam, policy, dam_company_rules(found, names, where))
    write_data_rules(data_check, state["version"], data_rules(found))
    return state


# The code that splits the company policy, aiac's component: a change to it splits the policy again.
RENDER_COMPANY = "".join(p.read_text() for p in sorted(Path(company_policy.__file__).parent.glob("*.py")))


def sentry_agents(live: dict) -> dict:
    """The agents with Sentry on (``spec.sentry: true``), as aiac's facts."""
    return {i: load_agent_cr(cr) for i, cr in live.items() if cr.get("spec", {}).get("sentry") is True}


def onboard(dam: DamApi, agent: dict, connections: list[dict], decide_fn=decide) -> dict:
    """Decide each of the agent's MCP Connections, whatever its host, from the tools and operations
    DAM lists for it, and write its tool rules to DAM. A Connection whose tools DAM has not read yet
    is skipped until it has. Returns each decided Connection's state; raises when the PRB or DAM
    fails."""
    out = {}
    for conn in sorted(connections, key=lambda c: c["connection"]):
        name = conn.get("name") or conn["connection"]
        if conn.get("tools") is None:
            log("tools-not-read", agent=agent["id"], connection=conn["connection"], name=name,
                host=conn.get("host"))
            continue
        decided = decide_fn(agent, {**conn, "name": name})
        rules = tool_rules(decided)
        answer = dam.put_rules(agent["id"], conn["connection"], rules)
        log("rules-written", agent=agent["id"], connection=conn["connection"], rules=len(rules),
            written=answer.get("written"), unchanged=answer.get("unchanged"), removed=answer.get("removed"),
            skipped=answer.get("skipped") or [])
        out[conn["connection"]] = {
            "name": name, "host": conn.get("host"), "generated_at": decided["generated_at"],
            "tools": {n: {"effect": t["effect"], "basis": t["basis"], "reason": t["reason"],
                          "limited": t.get("limited", True)}
                      for n, t in decided["tools"].items()},
        }
    return out


def held_description_rules(connections: list[dict]) -> dict[str, list]:
    """The rules from the description DAM holds on each of the agent's Connections, order-free."""
    return {c["connection"]: sorted([r["tool"], r.get("operation") or "", r["mode"], r.get("reason") or ""]
                                    for r in c.get("rules") or [] if r.get("origin") == "description")
            for c in connections}


def held_now(dam: DamApi, agent_id: str) -> dict[str, list] | None:
    """What DAM holds right after a write, so a later loop can tell when it is gone; None when DAM
    could not be read, which the next loop then repairs."""
    try:
        return held_description_rules(dam.connections(agent_id))
    except Exception:  # noqa: BLE001 - only the comparison is lost
        return None


def rewrite_if_missing(dam: DamApi, kube: Kube, agents: dict, agent_id: str, connections: list[dict]) -> None:
    """DAM no longer holds the description rules the last write left, as when a Connection's tool
    mode was set, which clears every grant's rules on purpose: write the decided rules again, with no
    LLM. A rule a person set meanwhile still wins in DAM."""
    known = agents[agent_id]
    held = held_description_rules(connections)
    if known.get("held") == held:
        return
    for conn_id, conn in sorted(known.get("connections", {}).items()):
        if conn_id not in held:
            continue
        rules = tool_rules({"tools": conn["tools"]})
        try:
            answer = dam.put_rules(agent_id, conn_id, rules)
        except Exception as err:  # noqa: BLE001 - tried again next loop
            log("rules-rewrite-failed", agent=agent_id, connection=conn_id, error=type(err).__name__,
                detail=str(err)[:300])
            return
        log("rules-rewritten", agent=agent_id, connection=conn_id, rules=len(rules),
            written=answer.get("written"), skipped=answer.get("skipped") or [])
    known["held"] = held_now(dam, agent_id)
    kube.save_data(agents)


def step(kube: Kube, dam: DamApi, agents: dict, policy: str, decide_fn=decide, seen: dict | None = None) -> dict:
    """One loop of the onboarding: drop the agents deleted or turned off, and onboard each agent
    with Sentry on whose fingerprint changed (or whose failed onboarding is due for a retry).
    ``agents`` is the state, updated in place. ``seen``, when given, keeps each agent's Connections
    as DAM last listed them (for the company policy's operations). Returns the agents with Sentry on."""
    seen = {} if seen is None else seen
    live = {cr["metadata"]["name"]: cr for cr in kube.agents()}
    enforcing = sentry_agents(live)

    for gone in sorted(set(seen) - set(enforcing)):
        seen.pop(gone)
    for gone in sorted(set(agents) - set(enforcing)):
        agents.pop(gone)
        log("dropped", agent=gone, reason="deleted" if gone not in live else "sentry off")
        kube.save_data(agents)

    for agent_id, agent in sorted(enforcing.items()):
        known = agents.get(agent_id)
        retry_due = not known or known.get("status") != "failed" or time.time() - known.get("failed_at", 0) >= RETRY_SECONDS
        if known and not known.get("fingerprint") and not retry_due:
            continue  # DAM's Connections could not be read: ask again after RETRY_SECONDS
        try:
            connections = dam.connections(agent_id)
        except Exception as err:  # noqa: BLE001 - DAM unreachable or refusing: the onboarding failed
            if known and (known.get("status") == "decided" or not retry_due):
                continue  # keep what DAM holds; ask again next loop
            agents[agent_id] = state_entry(agent, "failed", "", error=str(err)[:300])
            log("onboarding-failed", agent=agent_id, error=type(err).__name__, detail=str(err)[:300])
            continue
        seen[agent_id] = connections
        fp = fingerprint(agent, policy, connections)
        if known and known.get("fingerprint") == fp and known.get("status") == "decided":
            rewrite_if_missing(dam, kube, agents, agent_id, connections)
            continue
        if known and known.get("fingerprint") == fp and not retry_due:
            continue
        if not agent["description"]:
            agents[agent_id] = state_entry(agent, "failed", fp, error="the agent has no description")
            log("no-description", agent=agent_id, name=agent["name"])
            continue

        agents[agent_id] = state_entry(agent, "pending", fp)
        log("onboarding", agent=agent_id, name=agent["name"], reason="new" if not known else "changed")
        started = time.time()
        try:
            decided = onboard(dam, agent, connections, decide_fn)
        except Exception as err:  # noqa: BLE001 - any PRB or DAM failure: retried later
            agents[agent_id] = state_entry(agent, "failed", fp, error=str(err)[:300])
            log("onboarding-failed", agent=agent_id, error=type(err).__name__, detail=str(err)[:300])
            continue
        agents[agent_id] = state_entry(agent, "decided", fp, connections=decided)
        agents[agent_id]["held"] = held_now(dam, agent_id)
        kube.save_data(agents)
        decisions = [t for c in decided.values() for t in c["tools"].values()]
        allowed = sorted(n for c in decided.values() for n, t in c["tools"].items() if t["effect"] == "allow")
        log("onboarded", agent=agent_id, name=agent["name"], seconds=round(time.time() - started, 1),
            connections=sorted(decided), allowed=allowed, denied=len(decisions) - len(allowed))
    return enforcing


def main() -> None:
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")
    kube = Kube()
    dam = DamApi(DAM_API_URL, SENTRY_SERVICE_TOKEN)
    data_check = DataCheckApi(DATA_CHECK_URL, DATA_RULES_TOKEN)
    agents: dict[str, dict] = kube.load_data()
    company: dict = kube.load_company()
    keycloak = Keycloak()
    seen: dict[str, list[dict]] = {}
    log("started", decided=sorted(agents), namespace=AGENT_NAMESPACE, company_version=company.get("version"))
    while True:
        try:
            policy = POLICY_FILE.read_text()
            enforcing = step(kube, dam, agents, policy, seen=seen)
            try:
                connections = [c for agent_id in sorted(seen) for c in seen[agent_id]]
                company = company_step(kube, keycloak, company, connections, enforcing, dam, data_check)
            except Exception as err:  # noqa: BLE001 - DAM, Keycloak or the data check unreachable: retried next loop
                log("company-policy-unavailable", error=type(err).__name__, detail=str(err)[:300])
        except Exception as err:  # noqa: BLE001 - keep watching; the next loop retries
            log("loop-error", error=type(err).__name__, detail=str(err)[:300])
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
