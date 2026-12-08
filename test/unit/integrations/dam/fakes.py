"""Fakes for the DAM integration's unit tests: DAM's internal Sentry API and dg's API (HTTP servers
on 127.0.0.1), the Kubernetes side (Agent resources and the state store), the realm
roles and dg's catalogue, and DAM's MCP Connections as its API lists them."""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "test-service-token-7f3a"
DG_TOKEN = "test-dg-api-token-91c2"
POLICY = "Agents may do what their description says they do, and nothing else."
WORKBENCH = ("Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, "
             "posts comments, and hands an issue back and forth between the developer and the tester with its "
             "labels, ready for testing or needs a fix. It never closes issues.")
WORKBENCH_JOB = ("It reads and summarizes issues, posts comments, and hands an issue back and forth between the "
                 "developer and the tester with its labels, ready for testing or needs a fix.")

# What the stubbed PRB decides, by scope, as aiac's decision carries it: (effect, basis, limit).
# Everything else has no rule. issue_write.reopen is a deny the description does not state.
DECIDED = {
    "issue_read": ("allow", WORKBENCH_JOB, False),
    "add_issue_comment": ("allow", WORKBENCH_JOB, False),
    "issue_write.label": ("allow", WORKBENCH_JOB, False),
    "issue_write.close": ("deny", "It never closes issues.", True),
    "issue_write.reopen": ("deny", None, False),
}

# The tools a server lists, as DAM read them: name -> (readOnly, description). A tool with no
# description is listed without one, as from a server that gives none.
SERVER_TOOLS = {
    "issue_read": (True, "Get information about a specific issue in a GitHub repository."),
    "issue_write": (False, "Create a new or update an existing issue in a GitHub repository."),
    "add_issue_comment": (False, "Add a comment to a specific issue in a GitHub repository."),
    "search_issues": (True, "Search for issues in GitHub repositories."),
    "get_label": (True, "Get a specific label from a repository."),
    "list_tags": (True, None),
    "search_code": (True, "Search for code across GitHub repositories."),
    "merge_pull_request": (False, "Merge a pull request in a GitHub repository."),
    "delete_repository": (False, "Delete a GitHub repository."),
}
OPERATIONS = {"issue_write": ["close", "reopen", "assign", "label", "edit", "create"]}
EVERY = object()


def _answer(handler: BaseHTTPRequestHandler, status: int, body) -> None:
    data = json.dumps(body).encode()
    handler.send_response(status)
    handler.send_header("content-type", "application/json")
    handler.send_header("content-length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


class _Served:
    def start(self, handler: type[BaseHTTPRequestHandler]) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def puts(self, path: str | None = None) -> list[dict]:
        return [r for r in self.requests if r["method"] == "PUT" and (path is None or r["path"] == path)]


class FakeDam(_Served):
    """DAM's internal Sentry API: answers from ``connections`` and records every request."""

    def __init__(self) -> None:
        self.connections: dict[str, list[dict]] = {}
        self.requests: list[dict] = []
        self.get_status = 200
        self.put_status = 200
        self.policy = {"text": "", "version": 0, "rulesVersion": None, "rules": []}
        # Each Agent's policy, as DAM's internal Sentry API answers it; an Agent not listed has
        # none saved yet (version 0). ``agent_policy_status`` answers an Agent's GET with an error.
        self.agent_policies: dict[str, dict] = {}
        self.agent_policy_status: dict[str, int] = {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self) -> dict:
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                req = {"method": self.command, "path": self.path, "auth": self.headers.get("authorization"),
                       "body": body}
                fake.requests.append(req)
                return req

            def _authorized(self) -> bool:
                if self.headers.get("authorization") != f"Bearer {TOKEN}":
                    _answer(self, 401, {"error": "unauthorized", "message": "a valid service token is required"})
                    return False
                return True

            def do_GET(self):  # noqa: N802
                self._record()
                if not self._authorized():
                    return
                if self.path == "/internal/sentry/company-policy":
                    return _answer(self, 200, fake.policy)
                m = re.fullmatch(r"/internal/sentry/agents/([^/]+)/policy", self.path)
                if m:
                    status = fake.agent_policy_status.get(m[1], 200)
                    if status != 200:
                        return _answer(self, status, {"error": "sentry-off" if status == 409 else "not-found",
                                                      "message": "no"})
                    return _answer(self, 200, {"agentId": m[1], **fake.agent_policy(m[1])})
                m = re.fullmatch(r"/internal/sentry/agents/([^/]+)/tool-rules", self.path)
                if fake.get_status != 200:
                    return _answer(self, fake.get_status, {"error": "bad_request", "message": "agent id is malformed"})
                if not m:
                    return _answer(self, 404, {"error": "not_found", "message": "no such route"})
                _answer(self, 200, {"agentId": m[1], "connections": fake.connections.get(m[1], [])})

            def do_PUT(self):  # noqa: N802
                req = self._record()
                if not self._authorized():
                    return
                if self.path == "/internal/sentry/company-rules":
                    body = req["body"]
                    if any(r.get("kind") not in ("grant", "restrict") for r in body["rules"]):
                        return _answer(self, 400, {"error": "bad-request", "message": "a rule has no kind"})
                    if body["version"] != fake.policy["version"]:
                        return _answer(self, 409, {"error": "stale-version", "message": "the policy moved on"})
                    fake.policy = {**fake.policy, "rulesVersion": body["version"], "rules": [
                        {**r, "agents": [{"id": a, "name": None} for a in r["agents"]]} for r in body["rules"]]}
                    return _answer(self, 200, {"version": body["version"], "written": len(body["rules"])})
                m = re.fullmatch(r"/internal/sentry/agents/([^/]+)/policy-rules", self.path)
                if m:
                    body, held = req["body"], fake.agent_policy(m[1])
                    if any(r.get("kind") not in ("grant", "restrict") or not r.get("roles") or "agents" in r
                           or "dg_rules" in r for r in body["rules"]):
                        return _answer(self, 400, {"error": "bad-request", "message": "a malformed rule"})
                    if body["version"] != held["version"]:
                        return _answer(self, 409, {"error": "stale-version", "message": "the policy moved on"})
                    fake.agent_policies[m[1]] = {**held, "rulesVersion": body["version"], "rules": body["rules"]}
                    return _answer(self, 200, {"version": body["version"], "written": len(body["rules"])})
                if fake.put_status != 200:
                    return _answer(self, fake.put_status, {"error": "invalid_rules", "message": "rule 3: bad mode"})
                m = re.fullmatch(r"/internal/sentry/agents/([^/]+)/connections/([^/]+)/tool-rules", self.path)
                for conn in fake.connections.get(m[1], []) if m else []:
                    if conn["connection"] == m[2]:
                        conn["rules"] = [r for r in conn.get("rules") or [] if r.get("origin") != "description"] + [
                            {**r, "origin": "description"} for r in req["body"]["rules"]]
                n = len(req["body"]["rules"])
                _answer(self, 200, {"written": n, "unchanged": 0, "removed": 0, "skipped": []})

            def log_message(self, *args):  # quiet
                pass

        self.start(Handler)

    def agent_policy(self, agent_id: str) -> dict:
        return self.agent_policies.get(agent_id) or {"text": "", "version": 0, "rulesVersion": None, "rules": []}

    def agent_rule_puts(self, agent_id: str | None = None) -> list[dict]:
        return [r for r in self.puts() if r["path"].endswith("/policy-rules")
                and (agent_id is None or r["path"] == f"/internal/sentry/agents/{agent_id}/policy-rules")]


class FakeDg(_Served):
    """dg's API at its HTTP boundary, as the writes Sentry makes need it: the written rules of each
    scope (``/risk/rules/written/organisation`` and ``/risk/rules/written/agents/{agent}``, stored as
    written and answered back by GET), and the destination catalogue (``/risk/destinations``, with
    one operator entry from dg's file, and ``PUT /risk/destinations/{source}``). It checks what dg
    checks that the tests rely on: the body's scope agrees with its path, an agent's rules name only
    that agent, and a written entry is never internal nor trusted. ``refuse`` answers the next
    rule writes with 422 and those errors; ``unpublished`` with 502. Records every request."""

    OPERATOR_ENTRY = {"host_pattern": "*.github.com", "data_destination_types": ["github"],
                      "data_destination_category": "external", "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
                      "source": "operator"}

    def __init__(self) -> None:
        self.organisation: dict | None = None
        self.agents: dict[str, dict] = {}
        self.entries: list[dict] = [dict(self.OPERATOR_ENTRY)]
        self.refuse: list[str] | None = None
        self.unpublished = False
        self.requests: list[dict] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                fake.requests.append({"method": self.command, "path": self.path,
                                      "auth": self.headers.get("authorization"), "body": body})
                if self.headers.get("authorization") != f"Bearer {DG_TOKEN}":
                    return _answer(self, 401, {"error": "unauthorized"})
                if self.path == "/risk/rules/written/organisation":
                    return self._written(None, body)
                m = re.fullmatch(r"/risk/rules/written/agents/([^/]+)", self.path)
                if m:
                    return self._written(m[1], body)
                if self.path == "/risk/destinations" and self.command == "GET":
                    return _answer(self, 200, {"entries": fake.entries})
                m = re.fullmatch(r"/risk/destinations/([^/]+)", self.path)
                if m and self.command == "PUT":
                    return self._destinations(m[1], body)
                _answer(self, 404, {"error": "not found"})

            def _written(self, agent: str | None, body) -> None:
                held = fake.organisation if agent is None else fake.agents.get(agent)
                if self.command == "GET":
                    return _answer(self, 200, held) if held else _answer(self, 404, {"error": "not found"})
                scope = {"kind": "organisation"} if agent is None else {"kind": "agent", "processing_agents": [agent]}
                errors = [] if body.get("scope") == scope else ["scope must be as the path says"]
                for i, rule in enumerate(body["rules"]):
                    named = rule.get("processing_agents")
                    if named is not None and (agent is None or named != [{"agent_name": agent}]):
                        errors.append(f"rules[{i}]: processing_agents names that agent only")
                if fake.refuse is not None or errors:
                    errors = errors or fake.refuse
                    return _answer(self, 422, {"error": "write refused", "message": "; ".join(errors),
                                               "errors": errors})
                if fake.unpublished:
                    return _answer(self, 502, {"error": "publish failed", "message": "OPA refused the policy"})
                if agent is None:
                    fake.organisation = body
                else:
                    fake.agents[agent] = body
                _answer(self, 200, {**body, "rules": [r["rule_id"] for r in body["rules"]]})

            def _destinations(self, source: str, body) -> None:
                entries = body["entries"]
                if source == "operator" or any(e["data_destination_category"] == "internal"
                                               or e["data_destination_trust_level"].startswith("TRUSTED")
                                               for e in entries):
                    return _answer(self, 422, {"error": "write refused", "message": "never internal nor trusted",
                                               "errors": ["never internal nor trusted"]})
                fake.entries = [e for e in fake.entries if e["source"] != source] + [
                    {**e, "source": source} for e in entries]
                _answer(self, 200, {"source": source, "entries": entries})

            do_GET = do_PUT = do_DELETE = _handle

            def log_message(self, *args):  # quiet
                pass

        self.start(Handler)

    def written_puts(self, agent: str | None = None) -> list[dict]:
        path = "/risk/rules/written/organisation" if agent is None else f"/risk/rules/written/agents/{agent}"
        return self.puts(path)

    def of(self, source: str) -> list[dict]:
        return [e for e in self.entries if e["source"] == source]


class FakeKube:
    """The Agent resources, and the state store, in memory."""

    def __init__(self, crs: list[dict]) -> None:
        self.crs = crs
        self.saved: list[dict] = []
        self.companies: list[dict] = []
        self.agent_policies: list[dict] = []

    def agents(self) -> list[dict]:
        return self.crs

    def save_data(self, agents: dict) -> None:
        self.saved.append(json.loads(json.dumps(agents)))

    def save_company(self, company: dict) -> None:
        self.companies.append(json.loads(json.dumps(company)))

    def save_agent_policies(self, policies: dict) -> None:
        self.agent_policies.append(json.loads(json.dumps(policies)))

    def load_agent_policies(self) -> dict:
        return json.loads(json.dumps(self.agent_policies[-1])) if self.agent_policies else {}

    def load_data(self) -> dict:
        return json.loads(json.dumps(self.saved[-1])) if self.saved else {}

    def load_company(self) -> dict:
        return json.loads(json.dumps(self.companies[-1])) if self.companies else {}


class FakeRealmRoles:
    """A second realm-roles provider (aiac.idp.realm_roles.RealmRoles), not Keycloak."""

    def __init__(self, roles: list[str] | None = None) -> None:
        self.roles = ["developer", "tester"] if roles is None else roles
        self.calls = 0

    def role_names(self) -> list[str]:
        self.calls += 1
        return list(self.roles)


class FakeCatalogue:
    """dg's catalogue and rule vocabulary, as ``company.DgCatalogue`` gives them."""

    def __init__(self, rules: dict | None = None, error: Exception | None = None) -> None:
        from test.unit.agent.company_policy.vocabulary import DG_001, VOCABULARY

        self.rules = {"DG-001": DG_001} if rules is None else rules
        self.error = error
        self.vocabulary_error: Exception | None = None
        self._vocabulary = VOCABULARY

    def fetch(self) -> dict:
        if self.error is not None:
            raise self.error
        return self.rules

    def vocabulary(self):
        if self.vocabulary_error is not None:
            raise self.vocabulary_error
        return self._vocabulary


def cr(agent_id: str, description: str = WORKBENCH, **spec) -> dict:
    return {"metadata": {"name": agent_id}, "spec": {"name": agent_id, "description": description, **spec}}


def mcp_tool(name: str) -> dict:
    read_only, description = SERVER_TOOLS.get(name, (name.endswith("_read"), f"What {name} does."))
    return {"name": name, "readOnly": read_only, **({"description": description} if description else {})}


def github(conn_id: str = "conn-1", host: str = "api.githubcopilot.com", tools=EVERY, name: str = "GitHub",
           operations: dict | None = None, template: str = "custom-mcp-none") -> dict:
    """One of DAM's MCP Connections as its internal Sentry API lists it; ``tools=None`` while DAM has
    not read the server's tools."""
    names = list(SERVER_TOOLS) if tools is EVERY else tools
    return {
        "connection": conn_id, "name": name, "template": template, "host": host,
        "tools": None if names is None else [mcp_tool(t) for t in names],
        "operations": json.loads(json.dumps(OPERATIONS if operations is None else operations)),
        "rules": [],
    }
