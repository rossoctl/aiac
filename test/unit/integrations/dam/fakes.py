"""Fakes for the DAM integration's unit tests: DAM's internal Sentry API and Sentry's data check
(HTTP servers on 127.0.0.1), the Kubernetes side (Agent resources and the state store), the realm
roles and dg's catalogue, and DAM's MCP Connections as its API lists them."""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "test-service-token-7f3a"
DATA_RULES_TOKEN = "test-data-rules-token-91c2"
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


class FakeDataCheck(_Served):
    """Sentry's data check, at its HTTP boundary: holds the data rules in memory, as the real one
    does, and records every request."""

    def __init__(self) -> None:
        self.held: dict | None = None
        self.agents: dict[str, dict] = {}  # each Agent's policy's data rules, by Agent id
        self.requests: list[dict] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                fake.requests.append({"method": self.command, "path": self.path,
                                      "auth": self.headers.get("authorization"), "body": body})
                if self.headers.get("authorization") != f"Bearer {DATA_RULES_TOKEN}":
                    return _answer(self, 401, {"error": "unauthorized"})
                m = re.fullmatch(r"/v1/data-rules/agents/([^/]+)", self.path)
                if self.path != "/v1/data-rules" and not m:
                    return _answer(self, 404, {"error": "not found"})
                held = fake.agents.get(m[1]) if m else fake.held
                if self.command == "GET":
                    return _answer(self, 200, held) if held else _answer(self, 404, {"error": "none"})
                if held and body["version"] < held["version"]:
                    return _answer(self, 409, {"error": "stale-version"})
                if m:
                    fake.agents[m[1]] = body
                else:
                    fake.held = body
                _answer(self, 200, {"version": body["version"], "rules": len(body["rules"])})

            do_GET = do_PUT = _handle

            def log_message(self, *args):  # quiet
                pass

        self.start(Handler)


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
           operations: dict | None = None) -> dict:
    """One of DAM's MCP Connections as its internal Sentry API lists it; ``tools=None`` while DAM has
    not read the server's tools."""
    names = list(SERVER_TOOLS) if tools is EVERY else tools
    return {
        "connection": conn_id, "name": name, "host": host,
        "tools": None if names is None else [mcp_tool(t) for t in names],
        "operations": json.loads(json.dumps(OPERATIONS if operations is None else operations)),
        "rules": [],
    }
