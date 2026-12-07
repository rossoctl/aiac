"""The Sentry on DAM onboarder writes each agent's tool rules to DAM, with no LLM and no cluster.

Run from the aiac root: ``.venv/bin/pytest demo/dam/test_controller.py -p no:cacheprovider``.
The demo's tests live beside it, not under ``test/``, because the repo's tests must not depend on
``demo/``. A fake DAM (an HTTP server on 127.0.0.1) and a fake Kubernetes API stand in for the
cluster; the Policy Rules Builder's LLM call is stubbed.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import controller  # noqa: E402
import onboard_dam_agent  # noqa: E402
from aiac.agent.policy_rules_builder.graph import build_role_rules as REAL_BUILD_ROLE_RULES  # noqa: E402

TOKEN = "test-service-token-7f3a"
POLICY = "Agents may do what their description says they do, and nothing else."
WORKBENCH = ("Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, "
             "posts comments, and hands an issue back and forth between the developer and the tester with its "
             "labels, ready for testing or needs a fix. It never closes issues.")
MECHANISM = re.compile(r"\b(aiac|dg|opa|rego|policy service|sidecar|prb)\b", re.IGNORECASE)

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


def decide_as(monkeypatch, table: dict) -> None:
    """The stubbed PRB decides ``table`` instead of ``DECIDED``."""
    monkeypatch.setitem(globals(), "DECIDED", table)


@pytest.fixture(autouse=True)
def stub_prb(monkeypatch):
    """The PRB's LLM call: each scope of DECIDED with its effect, basis and limit, no rule for the rest."""
    from aiac.agent.policy_rules_builder import graph
    from aiac.policy.model.models import PolicyRule, RuleEffect

    calls = []

    def build_role_rules(role, scopes):
        calls.append({s.name: s.description for s in scopes})
        out = []
        for scope in scopes:
            tool = scope.name.split(".", 1)[1]
            if tool in DECIDED:
                effect, basis, limit = DECIDED[tool]
                out.append(PolicyRule(role=role, scope=scope, basis=basis, limit=limit,
                                      basis_source="quoted" if basis else None,
                                      effect=RuleEffect.ALLOW if effect == "allow" else RuleEffect.DENY))
        return out

    monkeypatch.setattr(graph, "build_role_rules", build_role_rules)
    return calls


class FakeDam:
    """DAM's internal Sentry API: answers from ``connections`` and records every request."""

    def __init__(self) -> None:
        self.connections: dict[str, list[dict]] = {}
        self.requests: list[dict] = []
        self.get_status = 200
        self.put_status = 200
        self.policy = {"text": "", "version": 0, "rulesVersion": None, "rules": []}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _record(self) -> dict:
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                req = {"method": self.command, "path": self.path, "auth": self.headers.get("authorization"),
                       "body": body}
                fake.requests.append(req)
                return req

            def _authorized(self) -> bool:
                if self.headers.get("authorization") != f"Bearer {TOKEN}":
                    self._answer(401, {"error": "unauthorized", "message": "a valid service token is required"})
                    return False
                return True

            def do_GET(self):  # noqa: N802
                self._record()
                if not self._authorized():
                    return
                if self.path == "/internal/sentry/company-policy":
                    return self._answer(200, fake.policy)
                m = re.fullmatch(r"/internal/sentry/agents/([^/]+)/tool-rules", self.path)
                if self.get_status_override():
                    return
                if not m:
                    return self._answer(404, {"error": "not_found", "message": "no such route"})
                self._answer(200, {"agentId": m[1], "connections": fake.connections.get(m[1], [])})

            def get_status_override(self) -> bool:
                if fake.get_status != 200:
                    self._answer(fake.get_status, {"error": "bad_request", "message": "agent id is malformed"})
                    return True
                return False

            def do_PUT(self):  # noqa: N802
                req = self._record()
                if not self._authorized():
                    return
                if self.path == "/internal/sentry/company-rules":
                    body = req["body"]
                    if body["version"] != fake.policy["version"]:
                        return self._answer(409, {"error": "stale-version", "message": "the policy moved on"})
                    fake.policy = {**fake.policy, "rulesVersion": body["version"], "rules": [
                        {**r, "agents": [{"id": a, "name": None} for a in r["agents"]]} for r in body["rules"]]}
                    return self._answer(200, {"version": body["version"], "written": len(body["rules"])})
                if fake.put_status != 200:
                    return self._answer(fake.put_status, {"error": "invalid_rules", "message": "rule 3: bad mode"})
                m = re.fullmatch(r"/internal/sentry/agents/([^/]+)/connections/([^/]+)/tool-rules", self.path)
                for conn in fake.connections.get(m[1], []) if m else []:
                    if conn["connection"] == m[2]:
                        conn["rules"] = [r for r in conn.get("rules") or [] if r.get("origin") != "description"] + [
                            {**r, "origin": "description"} for r in req["body"]["rules"]]
                n = len(req["body"]["rules"])
                self._answer(200, {"written": n, "unchanged": 0, "removed": 0, "skipped": []})

            def log_message(self, *args):  # quiet
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def puts(self) -> list[dict]:
        return [r for r in self.requests if r["method"] == "PUT"]


@pytest.fixture
def dam():
    fake = FakeDam()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


class FakeKube:
    def __init__(self, crs: list[dict]) -> None:
        self.crs = crs
        self.saved: list[dict] = []

    def agents(self) -> list[dict]:
        return self.crs

    def save_data(self, agents: dict) -> None:
        self.saved.append(json.loads(json.dumps(agents)))


def cr(agent_id: str, description: str = WORKBENCH, **spec) -> dict:
    return {"metadata": {"name": agent_id}, "spec": {"name": agent_id, "description": description, **spec}}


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


def run(dam: FakeDam, kube: FakeKube, state: dict, token: str = TOKEN, seen: dict | None = None) -> dict:
    return controller.step(kube, controller.DamApi(dam.url, token), state, POLICY, seen=seen)


def description_sentences() -> set[str]:
    return set(re.split(r"(?<=[.!?])\s+", WORKBENCH))


def test_onboarding_writes_the_rules_to_dam(dam):
    dam.connections["agent-w"] = [github(tools=["issue_read", "issue_write", "add_issue_comment", "search_issues"])]
    kube, state = FakeKube([cr("agent-w", sentry=True)]), {}
    run(dam, kube, state)

    get, put, reread = dam.requests
    assert (reread["method"], reread["path"]) == ("GET", get["path"]), "what DAM holds after the write is read"
    assert (get["method"], get["path"], get["auth"]) == ("GET", "/internal/sentry/agents/agent-w/tool-rules",
                                                         f"Bearer {TOKEN}")
    assert put["path"] == "/internal/sentry/agents/agent-w/connections/conn-1/tool-rules"
    assert put["auth"] == f"Bearer {TOKEN}"
    rules = {(r["tool"], r["operation"]): r for r in put["body"]["rules"]}
    assert set(put["body"]) == {"rules"}
    # An allow for what the description grants; a block only where it states a limit. A tool or
    # operation it does not name (search_issues, issue_write assign) gets no rule: it follows
    # the owner's default.
    assert set(rules) == {("issue_read", None), ("add_issue_comment", None),
                          ("issue_write", "label"), ("issue_write", "close")}
    assert ("issue_write", None) not in rules
    assert rules[("issue_read", None)]["mode"] == "allow"
    assert rules[("issue_write", "label")]["mode"] == "allow"
    assert rules[("issue_write", "close")]["mode"] == "block"
    assert all(set(r) == {"tool", "operation", "mode", "reason"} for r in rules.values())

    # The reasons are the description's own sentences, verbatim.
    assert rules[("issue_write", "close")]["reason"] == "It never closes issues."
    assert rules[("add_issue_comment", None)]["reason"].startswith("It reads and summarizes issues, posts comments")
    for rule in rules.values():
        assert set(re.split(r"(?<=[.!?])\s+", rule["reason"])) <= description_sentences()

    assert state["agent-w"]["status"] == "decided"
    assert set(state["agent-w"]["connections"]) == {"conn-1"}
    assert kube.saved and "rego" not in json.dumps(kube.saved[-1])

    # Nothing changed: no second onboarding.
    run(dam, kube, state)
    assert len(dam.puts()) == 1


def test_a_new_connection_onboards_again(dam):
    dam.connections["agent-w"] = [github()]
    kube, state = FakeKube([cr("agent-w", sentry=True)]), {}
    run(dam, kube, state)
    dam.connections["agent-w"].append(github("conn-2"))
    run(dam, kube, state)
    assert [p["path"].split("/")[-2] for p in dam.puts()] == ["conn-1", "conn-1", "conn-2"]


def test_every_connection_on_every_host_gets_rules_from_the_description(dam, stub_prb):
    """#11: two Connections on different hosts are each decided, under their own names, and each
    gets the rules the description grants or limits."""
    dam.connections["agent-w"] = [
        github("conn-gh", tools=["issue_read", "issue_write"]),
        github("conn-tr", host="mcp.tracker.example", name="Tracker", tools=["issue_read", "add_issue_comment"],
               operations={}),
    ]
    state: dict = {}
    run(dam, FakeKube([cr("agent-w", sentry=True)]), state)
    puts = {p["path"].split("/")[-2]: {(r["tool"], r["operation"]): r["mode"] for r in p["body"]["rules"]}
            for p in dam.puts()}
    assert puts == {
        "conn-gh": {("issue_read", None): "allow", ("issue_write", "label"): "allow",
                    ("issue_write", "close"): "block"},
        "conn-tr": {("issue_read", None): "allow", ("add_issue_comment", None): "allow"},
    }
    scopes = [sorted(c) for c in stub_prb]
    assert ["GitHub.issue_read", "GitHub.issue_write.assign"] <= scopes[0][:2]
    assert scopes[1] == ["Tracker.add_issue_comment", "Tracker.issue_read"]
    decided = state["agent-w"]["connections"]
    assert {c: (d["name"], d["host"]) for c, d in decided.items()} == {
        "conn-gh": ("GitHub", "api.githubcopilot.com"), "conn-tr": ("Tracker", "mcp.tracker.example")}
    assert set(state["agent-w"]["held"]) == {"conn-gh", "conn-tr"}


def test_no_host_connection_or_tool_catalogue_is_set_in_code():
    """#11, #12, #13: no host, Connection name, operation list or tool file in aiac's adapter."""
    assert not (HERE / "github-mcp-tools.json").exists()
    for source in ("controller.py", "onboard_dam_agent.py"):
        code = (HERE / source).read_text()
        for name in ("api.githubcopilot.com", "github-mcp", "MCP_HOST", "CONNECTION", "TOOLS_FILE",
                     "github-mcp-tools.json"):
            assert name not in code, f"{source} names {name}"
        for op in ("close", "reopen", "assign", "label", "edit"):
            assert f'"{op}"' not in code, f"{source} lists the operation {op}"
        assert '"issue_write"' not in code
    for attr in ("MCP_HOST", "CONNECTION", "TOOLS_FILE"):
        assert not hasattr(controller, attr)


def test_the_operations_decided_are_exactly_those_dam_names(dam, stub_prb):
    """#12: aiac decides each operation DAM names for a tool, and no other, as ``<tool>.<operation>``,
    with a short generic description unless DAM gives one."""
    dam.connections["agent-w"] = [github(tools=["issue_write", "issue_read"],
                                         operations={"issue_write": ["close", "lock"]})]
    state: dict = {}
    run(dam, FakeKube([cr("agent-w", sentry=True)]), state)
    (scopes,) = stub_prb
    assert scopes == {"GitHub.issue_read": SERVER_TOOLS["issue_read"][1],
                      "GitHub.issue_write.close": "close through issue_write",
                      "GitHub.issue_write.lock": "lock through issue_write"}
    assert set(state["agent-w"]["connections"]["conn-1"]["tools"]) == {"issue_read", "issue_write.close",
                                                                      "issue_write.lock"}
    (put,) = dam.puts()
    assert {(r["tool"], r["operation"]) for r in put["body"]["rules"]} == {("issue_read", None),
                                                                          ("issue_write", "close")}

    # DAM names a new operation: the agent is decided again, with it.
    dam.connections["agent-w"][0]["operations"]["issue_write"].append("label")
    run(dam, FakeKube([cr("agent-w", sentry=True)]), state)
    assert "GitHub.issue_write.label" in stub_prb[-1]


def test_a_description_dam_gives_for_an_operation_is_used():
    from onboard_dam_agent import scopes_of

    conn = github(tools=["issue_write"], operations={"issue_write": {"close": "Close an issue.", "lock": ""}})
    assert {n: m["description"] for n, m in scopes_of(conn).items()} == {
        "issue_write.close": "Close an issue.", "issue_write.lock": "lock through issue_write"}


def test_the_company_policy_decides_issue_write_per_operation():
    ops, _ = controller.company_operations([github(tools=["issue_write", "add_issue_comment"])])
    assert sorted(n for n in ops if n.startswith("GitHub.issue_write")) == [
        f"GitHub.issue_write.{op}" for op in ("assign", "close", "create", "edit", "label", "reopen")]
    assert "GitHub.issue_write" not in ops and "GitHub.add_issue_comment" in ops


def test_a_change_to_aiacs_split_component_splits_the_policy_again():
    from aiac.agent.company_policy.prompts import INSTRUCTIONS

    assert INSTRUCTIONS in controller.RENDER_COMPANY


def test_while_dam_has_not_read_the_tools_the_connection_is_skipped(dam, caplog, stub_prb):
    """#13: ``tools: null`` is skipped, and logged, until DAM has read the server's tools."""
    caplog.set_level(logging.INFO, logger="aiac-dam-onboarder")
    dam.connections["agent-w"] = [github("conn-1", tools=None), github("conn-2", host="mcp.tracker.example",
                                                                       name="Tracker", tools=["issue_read"])]
    kube, state = FakeKube([cr("agent-w", sentry=True)]), {}
    run(dam, kube, state)
    assert [p["path"].split("/")[-2] for p in dam.puts()] == ["conn-2"]
    assert set(state["agent-w"]["connections"]) == {"conn-2"}
    assert "tools-not-read" in caplog.text and "conn-1" in caplog.text
    assert all(not any(n.startswith("GitHub.") for n in c) for c in stub_prb)

    dam.connections["agent-w"][0]["tools"] = [mcp_tool("issue_read")]  # DAM read them
    run(dam, kube, state)
    assert [p["path"].split("/")[-2] for p in dam.puts()][-2:] == ["conn-1", "conn-2"]
    assert set(state["agent-w"]["connections"]) == {"conn-1", "conn-2"}


def test_a_tool_the_server_added_is_decided_at_the_next_onboarding(dam, stub_prb):
    """#13: a tool the server adds is decided from its own description; a tool without one gets an
    empty description."""
    dam.connections["agent-w"] = [github(tools=["issue_read", "list_tags"])]
    kube, state = FakeKube([cr("agent-w", sentry=True)]), {}
    run(dam, kube, state)
    assert stub_prb[-1]["GitHub.list_tags"] == ""
    assert stub_prb[-1]["GitHub.issue_read"] == SERVER_TOOLS["issue_read"][1]

    dam.connections["agent-w"][0]["tools"].append(
        {"name": "ui_get", "readOnly": True, "description": "Get the state of a GitHub UI view."})
    run(dam, kube, state)
    assert len(stub_prb) == 2
    assert stub_prb[-1]["GitHub.ui_get"] == "Get the state of a GitHub UI view."
    assert "ui_get" in state["agent-w"]["connections"]["conn-1"]["tools"]

    # A tool's description changing on the server decides it again too.
    dam.connections["agent-w"][0]["tools"][-1]["description"] = "Get a GitHub UI view."
    run(dam, kube, state)
    assert len(stub_prb) == 3


QA = ("Final QA review. It reads an issue and its history, posts the sign-off comment, and closes the issue as "
      "completed, or as not planned. It never relabels issues and never changes what an issue says.")
QA_JOB = ("It reads an issue and its history, posts the sign-off comment, and closes the issue as completed, or as "
          "not planned.")
QA_LIMIT = "It never relabels issues and never changes what an issue says."


def test_the_decision_alone_says_what_never_relabels_limits(dam, monkeypatch):
    """#14, qa-signoff: aiac's decision says "never relabels issues" limits issue_write.label, and
    get_label, which only reads labels, is not limited (here a deny the description does not state):
    the adapter blocks the one, with its sentence, and writes no rule for the other."""
    decide_as(monkeypatch, {
        "issue_read": ("allow", QA_JOB, False),
        "issue_write.close": ("allow", QA_JOB, False),
        "issue_write.label": ("deny", QA_LIMIT, True),
        "get_label": ("deny", None, False),
    })
    dam.connections["agent-q"] = [github(tools=["issue_read", "issue_write", "get_label"])]
    run(dam, FakeKube([cr("agent-q", description=QA, sentry=True)]), {})
    (put,) = dam.puts()
    rules = {(r["tool"], r["operation"]): (r["mode"], r["reason"]) for r in put["body"]["rules"]}
    assert rules == {
        ("issue_read", None): ("allow", QA_JOB),
        ("issue_write", "close"): ("allow", QA_JOB),
        ("issue_write", "label"): ("block", QA_LIMIT),
    }


def test_a_limit_the_decision_states_blocks_even_a_tool_that_reads(dam, monkeypatch):
    """The adapter keeps no read-only exception of its own: a limit is what the decision says."""
    decide_as(monkeypatch, {"get_label": ("deny", "It never looks at labels.", True)})
    dam.connections["agent-q"] = [github(tools=["get_label"])]
    run(dam, FakeKube([cr("agent-q", description="Reads issues. It never looks at labels.", sentry=True)]), {})
    (put,) = dam.puts()
    assert put["body"]["rules"] == [{"tool": "get_label", "operation": None, "mode": "block",
                                     "reason": "It never looks at labels."}]


def test_a_deny_without_a_limit_gets_no_rule(dam):
    """issue_write.reopen: the decision denies it but the description states no limit on it."""
    dam.connections["agent-w"] = [github(tools=["issue_write"])]
    state: dict = {}
    run(dam, FakeKube([cr("agent-w", sentry=True)]), state)
    (put,) = dam.puts()
    assert {(r["operation"], r["mode"]) for r in put["body"]["rules"]} == {("label", "allow"), ("close", "block")}
    reopen = state["agent-w"]["connections"]["conn-1"]["tools"]["issue_write.reopen"]
    assert (reopen["effect"], reopen["limited"]) == ("deny", False)


def test_a_tool_the_description_does_not_name_gets_no_rule(dam):
    dam.connections["agent-w"] = [github(tools=["issue_read", "list_tags", "search_code"])]
    run(dam, FakeKube([cr("agent-w", sentry=True)]), {})
    (put,) = dam.puts()
    assert {r["tool"] for r in put["body"]["rules"]} == {"issue_read"}


def test_an_agent_without_sentry_is_not_onboarded(dam, stub_prb):
    dam.connections["agent-a"] = [github()]
    state: dict = {}
    run(dam, FakeKube([cr("agent-a"), cr("agent-b", sentry=False), cr("agent-c", mcpPolicyEnforcement=True)]), state)
    assert dam.requests == [] and stub_prb == [] and state == {}


def test_an_agent_turned_off_or_deleted_is_dropped_without_calling_dam(dam):
    dam.connections["agent-w"] = [github()]
    dam.connections["agent-x"] = [github()]
    kube, state = FakeKube([cr("agent-w", sentry=True), cr("agent-x", sentry=True)]), {}
    run(dam, kube, state)
    assert set(state) == {"agent-w", "agent-x"}
    calls = len(dam.requests)
    kube.crs = [cr("agent-w", sentry=False)]
    run(dam, kube, state)
    assert state == {} and kube.saved[-1] == {}
    assert len(dam.requests) == calls


@pytest.mark.parametrize("where", ["get-401", "get-400", "put-400", "put-401"])
def test_dam_refusing_marks_the_onboarding_failed(dam, caplog, monkeypatch, where):
    caplog.set_level(logging.INFO, logger="aiac-dam-onboarder")
    dam.connections["agent-w"] = [github()]
    method, status = where.split("-")
    token = TOKEN
    if status == "401":
        token = "wrong-token-9c1d" if method == "get" else TOKEN
        if method == "put":
            dam.put_status = 401
    elif method == "get":
        dam.get_status = 400
    else:
        dam.put_status = 400
    kube, state = FakeKube([cr("agent-w", sentry=True)]), {}
    run(dam, kube, state, token=token)

    assert state["agent-w"]["status"] == "failed"
    assert status in state["agent-w"]["error"]
    assert kube.saved == []
    logged = caplog.text
    assert "onboarding-failed" in logged and status in logged
    if status == "400":
        assert ("agent id is malformed" if method == "get" else "rule 3: bad mode") in logged
    assert TOKEN not in logged and "wrong-token-9c1d" not in logged

    # Not retried before RETRY_SECONDS, retried after.
    dam.get_status = dam.put_status = 200
    run(dam, kube, state)
    assert state["agent-w"]["status"] == "failed"
    monkeypatch.setattr(controller, "RETRY_SECONDS", 0)
    run(dam, kube, state)
    assert state["agent-w"]["status"] == "decided"


def test_an_agent_without_a_description_is_failed_and_dam_is_not_written(dam):
    dam.connections["agent-w"] = [github()]
    state: dict = {}
    run(dam, FakeKube([cr("agent-w", description="", sentry=True)]), state)
    assert state["agent-w"]["status"] == "failed" and dam.puts() == []


DESCRIPTIONS = [
    WORKBENCH,
    "Final QA review. It reads an issue and its history, posts the sign-off comment, and closes the issue as "
    "completed, or as not planned. It never relabels issues and never changes what an issue says.",
    "Issue triage assistant.",
    "Reads   pull requests\n and comments on them. Does not merge.",
]


def test_an_allow_uses_its_basis_and_a_rule_without_one_the_description_capped(monkeypatch):
    long = "Reads issues. " + "x" * 2000
    decide_as(monkeypatch, {"issue_read": ("allow", "Reads issues.", False),
                            "add_issue_comment": ("allow", None, False)})
    agent = {"id": "a", "name": "a", "description": long}
    tools = onboard_dam_agent.decide(agent, github(tools=["issue_read", "add_issue_comment", "search_code"]))["tools"]
    assert tools["issue_read"]["reason"] == "Reads issues."
    assert tools["add_issue_comment"]["reason"] == long[:1000]
    assert tools["search_code"]["reason"] == long[:1000] and tools["search_code"]["basis"] == "no rule grants it"
    for t in tools.values():
        assert not MECHANISM.search(t["reason"]) and "for agent" not in t["reason"]


def test_no_regex_or_word_match_heuristic_remains_in_the_adapter():
    """#14: the reason and the limit come from aiac's decision, not from matching words."""
    for name in ("_NEGATION", "is_limit", "speaking_of", "sentences", "reason_for", "granting_sentence",
                 "_GENERIC_TOOL_WORDS"):
        assert not hasattr(onboard_dam_agent, name), name
    code = (HERE / "onboard_dam_agent.py").read_text()
    assert "import re" not in code and "re.compile" not in code and "re.split" not in code
    assert 'get("readOnlyHint") and' not in code, "no read-only exception to a limit"


@pytest.mark.llm
def test_live_the_qa_signoff_limit_falls_on_label_not_get_label(monkeypatch):
    """Live LLM, deselected by default (``-m llm``): the real Policy Rules Builder, on qa-signoff's
    description, limits issue_write.label with its sentence and does not limit get_label."""
    import os

    missing = [k for k in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY") if not os.environ.get(k)]
    if missing:
        pytest.skip(f"no LLM endpoint: {', '.join(missing)} not set")
    monkeypatch.setenv("AIAC_POLICY_FILE", str(HERE / "policy.md"))
    from aiac.agent.policy_rules_builder import graph
    monkeypatch.setattr(graph, "build_role_rules", REAL_BUILD_ROLE_RULES)

    agent = {"id": "qa-signoff", "name": "qa-signoff", "description": QA}
    tools = onboard_dam_agent.decide(agent, github(tools=["issue_read", "issue_write", "get_label",
                                                          "add_issue_comment"]))["tools"]
    label, get_label = tools["issue_write.label"], tools["get_label"]
    assert (label["effect"], label["limited"]) == ("deny", True)
    assert "never relabels" in label["reason"] and label["reason"] in QA
    assert not get_label["limited"]
    assert tools["issue_write.close"]["effect"] == "allow"


def test_description_rules_dam_cleared_are_written_again_without_the_llm(dam, stub_prb):
    """Setting a Connection's tool mode clears every grant's tool rules on purpose; the onboarder
    notices on its next loop and writes the rules it already decided again, with no LLM call."""
    dam.connections["agent-w"] = [github(tools=["issue_read", "issue_write", "add_issue_comment"])]
    kube, state = FakeKube([cr("agent-w", sentry=True)]), {}
    run(dam, kube, state)
    (first,) = dam.puts()
    calls = len(stub_prb)
    run(dam, kube, state)
    assert len(dam.puts()) == 1, "nothing changed in DAM: nothing is written"

    dam.connections["agent-w"][0]["rules"] = []  # the owner set the Connection's tool mode
    run(dam, kube, state)
    assert len(dam.puts()) == 2
    assert dam.puts()[1]["body"] == first["body"]
    assert len(stub_prb) == calls, "the rules already decided are reused"
    run(dam, kube, state)
    assert len(dam.puts()) == 2


def test_a_description_rule_dam_holds_differently_is_written_again(dam):
    dam.connections["agent-w"] = [github(tools=["issue_read", "issue_write"])]
    kube, state = FakeKube([cr("agent-w", sentry=True)]), {}
    run(dam, kube, state)
    rules = dam.connections["agent-w"][0]["rules"]
    close = next(r for r in rules if r["operation"] == "close")
    close["mode"] = "allow"
    run(dam, kube, state)
    assert len(dam.puts()) == 2
    rewritten = {(r["tool"], r["operation"]): r["mode"] for r in dam.puts()[1]["body"]["rules"]}
    assert rewritten[("issue_write", "close")] == "block"


class FakeKeycloak:
    def roles(self) -> list[str]:
        return ["developer", "tester"]


DATA_RULES_TOKEN = "test-data-rules-token-91c2"


class FakeDataCheck:
    """Sentry's data check, at its HTTP boundary: holds the data rules in memory, as the real one
    does, and records every request."""

    def __init__(self) -> None:
        self.held: dict | None = None
        self.requests: list[dict] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                fake.requests.append({"method": self.command, "path": self.path,
                                      "auth": self.headers.get("authorization"), "body": body})
                if self.headers.get("authorization") != f"Bearer {DATA_RULES_TOKEN}":
                    return self._answer(401, {"error": "unauthorized"})
                if self.path != "/v1/data-rules":
                    return self._answer(404, {"error": "not found"})
                if self.command == "GET":
                    return self._answer(200, fake.held) if fake.held else self._answer(404, {"error": "none"})
                if fake.held and body["version"] < fake.held["version"]:
                    return self._answer(409, {"error": "stale-version"})
                fake.held = body
                self._answer(200, {"version": body["version"], "rules": len(body["rules"])})

            do_GET = do_PUT = _handle

            def log_message(self, *args):  # quiet
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def puts(self) -> list[dict]:
        return [r for r in self.requests if r["method"] == "PUT"]


@pytest.fixture
def data_check():
    fake = FakeDataCheck()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


class CompanyKube(FakeKube):
    def __init__(self) -> None:
        super().__init__([])
        self.companies: list[dict] = []

    def save_company(self, company: dict) -> None:
        self.companies.append(json.loads(json.dumps(company)))


STORY = ("Only testers close an issue, and the QA sign-off agent is used by testers only. "
         "Personal data must not be sent to an untrusted external destination.")


@pytest.fixture
def company(monkeypatch, dam, data_check):
    """The company step with the split's LLM pass stubbed, against the fake DAM and the fake data
    check, with a dg catalogue of one rule."""
    from aiac.agent import company_policy

    splits: list[str] = []

    seen_ops: list[dict] = []

    def split(text, operations, agents, roles, catalog):
        splits.append(text)
        seen_ops.append(operations)
        return company_policy.Split(
            role_rules=[
                company_policy.RoleRule(text="Only testers close an issue.",
                                        operations=["GitHub.issue_write.close"], roles=["tester"]),
                company_policy.RoleRule(text="The QA sign-off agent is used by testers only.",
                                        agents=["qa-signoff"], roles=["tester"]),
            ],
            data_rules=[company_policy.DataRule(text="Personal data must not be sent to an untrusted external "
                                                     "destination.", dg_rules=["DG-001"])],
        )

    monkeypatch.setattr(company_policy, "split", split)
    monkeypatch.setattr(company_policy, "load_dg_catalogue", lambda path: {"DG-001": {}})
    kube = CompanyKube()
    enforcing = {"agent-q": {"name": "qa-signoff", "description": "Final QA review."}}
    connections = [github()]
    state: dict = {}

    def step() -> None:
        nonlocal state
        state = controller.company_step(kube, FakeKeycloak(), state, connections, enforcing,
                                        controller.DamApi(dam.url, TOKEN),
                                        controller.DataCheckApi(data_check.url, DATA_RULES_TOKEN))

    return {"splits": splits, "kube": kube, "step": step, "connections": connections, "operations": seen_ops}


def company_puts(dam: FakeDam) -> list[dict]:
    return [r for r in dam.puts() if r["path"] == "/internal/sentry/company-rules"]


DATA_SENTENCE = "Personal data must not be sent to an untrusted external destination."


def test_the_split_writes_only_access_control_rules_to_dam(dam, company, data_check):
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    (put,) = company_puts(dam)
    assert put["auth"] == f"Bearer {TOKEN}"
    assert put["body"] == {"version": 1, "rules": [
        {"text": "Only testers close an issue.",
         "operations": [{"host": "api.githubcopilot.com", "tool": "issue_write", "operation": "close"}],
         "agents": [], "roles": ["tester"]},
        {"text": "The QA sign-off agent is used by testers only.", "operations": [], "agents": ["agent-q"],
         "roles": ["tester"]},
    ]}
    assert "DG-001" not in json.dumps(put["body"]) and "Personal data" not in json.dumps(put["body"])
    # The data rules go to the data check instead, with its own token.
    (written,) = data_check.puts()
    assert written["auth"] == f"Bearer {DATA_RULES_TOKEN}"
    assert written["body"] == {"version": 1, "rules": [{"text": DATA_SENTENCE, "dg_rules": ["DG-001"]}]}

    company["step"]()
    assert len(company_puts(dam)) == 1 and company["splits"] == [STORY]
    assert len(data_check.puts()) == 1


def test_the_data_rules_are_written_again_when_the_data_check_lost_them(dam, company, data_check):
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    data_check.held = None  # the data check restarted: written again, no new split
    company["step"]()
    assert [p["body"]["version"] for p in data_check.puts()] == [1, 1]
    assert data_check.held == {"version": 1, "rules": [{"text": DATA_SENTENCE, "dg_rules": ["DG-001"]}]}
    assert company["splits"] == [STORY]

    dam.policy = {**dam.policy, "text": STORY + " Developers may comment.", "version": 2}
    company["step"]()
    assert data_check.held["version"] == 2 and len(company["splits"]) == 2


def test_a_policy_without_data_rules_writes_none_to_the_data_check(dam, company, data_check, monkeypatch):
    from aiac.agent import company_policy

    monkeypatch.setattr(company_policy, "split", lambda *args: company_policy.Split())
    dam.policy = {"text": "Be kind.", "version": 4, "rulesVersion": None, "rules": []}
    company["step"]()
    assert data_check.held == {"version": 4, "rules": []}


def test_before_any_policy_is_saved_dam_gets_nothing_and_the_data_check_no_rules(dam, company, data_check,
                                                                                monkeypatch):
    from aiac.agent import company_policy

    monkeypatch.setattr(company_policy, "split", lambda *args: company_policy.Split())
    dam.policy = {"text": "", "version": 0, "rulesVersion": None, "rules": []}
    company["step"]()
    company["step"]()
    assert company_puts(dam) == []
    assert data_check.held == {"version": 0, "rules": []}


def test_a_newer_version_the_data_check_holds_is_left_alone(dam, company, data_check):
    data_check.held = {"version": 9, "rules": []}
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    assert data_check.held == {"version": 9, "rules": []}
    assert len(company_puts(dam)) == 1


def test_a_new_version_replaces_the_rules_and_missing_ones_are_written_again(dam, company):
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    dam.policy = {**dam.policy, "text": STORY + " Developers may comment.", "version": 2}
    company["step"]()
    assert [p["body"]["version"] for p in company_puts(dam)] == [1, 2]
    assert len(company["splits"]) == 2

    dam.policy = {**dam.policy, "rules": []}  # DAM lost its rules: written again, no new split
    company["step"]()
    assert len(company_puts(dam)) == 3 and len(company["splits"]) == 2

    dam.policy = {**dam.policy, "version": 3}  # the same text saved again: the split holds
    company["step"]()
    assert company_puts(dam)[-1]["body"]["version"] == 3 and len(company["splits"]) == 2


def test_a_stale_version_is_left_to_the_next_loop(dam, company, monkeypatch):
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    real = controller.DamApi.company_policy
    monkeypatch.setattr(controller.DamApi, "company_policy",
                        lambda self: {**real(self), "version": 1} if dam.policy["version"] == 2 else real(self))
    dam.policy = {**dam.policy, "version": 2}
    company["step"]()
    assert dam.policy["rulesVersion"] is None
    monkeypatch.setattr(controller.DamApi, "company_policy", real)
    company["step"]()
    assert dam.policy["rulesVersion"] == 2


def test_the_company_policy_is_split_against_each_connections_tools_and_operations(dam, company):
    """The company step takes its operations from the Connections as DAM lists them, per Connection,
    and puts each operation on its own Connection's host."""
    company["connections"][:] = [
        github("conn-gh", tools=["issue_read", "issue_write"]),
        github("conn-tr", host="mcp.tracker.example", name="Tracker", tools=["issue_read"], operations={}),
        github("conn-new", host="mcp.new.example", name="New", tools=None),
    ]
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    (ops,) = company["operations"]
    assert ops == {
        "GitHub.issue_read": SERVER_TOOLS["issue_read"][1],
        **{f"GitHub.issue_write.{op}": f"{op} through issue_write" for op in OPERATIONS["issue_write"]},
        "Tracker.issue_read": SERVER_TOOLS["issue_read"][1],
    }
    (put,) = company_puts(dam)
    assert put["body"]["rules"][0]["operations"] == [
        {"host": "api.githubcopilot.com", "tool": "issue_write", "operation": "close"}]

    # A tool the server added is a new operation: the policy is split again.
    company["connections"][1]["tools"].append(mcp_tool("add_issue_comment"))
    company["step"]()
    assert len(company["splits"]) == 2 and "Tracker.add_issue_comment" in company["operations"][-1]


def test_an_operation_on_connections_of_one_name_on_two_hosts_covers_both(company, dam, monkeypatch):
    from aiac.agent import company_policy

    monkeypatch.setattr(company_policy, "split", lambda *args: company_policy.Split(role_rules=[
        company_policy.RoleRule(text="Only testers read issues.", operations=["GitHub.issue_read"],
                                roles=["tester"])]))
    company["connections"][:] = [github("conn-a", tools=["issue_read"]),
                                 github("conn-b", host="ghe.example.com", tools=["issue_read"])]
    dam.policy = {"text": "Only testers read issues.", "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    (put,) = company_puts(dam)
    assert put["body"]["rules"][0]["operations"] == [
        {"host": "api.githubcopilot.com", "tool": "issue_read", "operation": None},
        {"host": "ghe.example.com", "tool": "issue_read", "operation": None}]


def test_the_connections_dam_listed_are_kept_for_the_company_policy(dam):
    dam.connections["agent-w"] = [github()]
    dam.connections["agent-x"] = [github("conn-2", host="mcp.tracker.example", name="Tracker")]
    seen: dict = {}
    kube = FakeKube([cr("agent-w", sentry=True), cr("agent-x", sentry=True)])
    run(dam, kube, {}, seen=seen)
    assert {a: [c["connection"] for c in cs] for a, cs in seen.items()} == {"agent-w": ["conn-1"],
                                                                            "agent-x": ["conn-2"]}
    kube.crs = [cr("agent-w", sentry=True)]
    run(dam, kube, {}, seen=seen)
    assert set(seen) == {"agent-w"}
