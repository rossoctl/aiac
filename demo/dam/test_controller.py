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
from onboard_dam_agent import reason_for  # noqa: E402

TOKEN = "test-service-token-7f3a"
CATALOGUE = (HERE / "github-mcp-tools.json").read_text()
POLICY = "Agents may do what their description says they do, and nothing else."
WORKBENCH = ("Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, "
             "posts comments, and hands an issue back and forth between the developer and the tester with its "
             "labels, ready for testing or needs a fix. It never closes issues.")
MECHANISM = re.compile(r"\b(aiac|dg|opa|rego|policy service|sidecar|prb)\b", re.IGNORECASE)

# What the stubbed PRB decides, by scope: everything else has no rule.
ALLOW = {"issue_read", "add_issue_comment", "issue_write.label"}
DENY = {"issue_write.close"}


@pytest.fixture(autouse=True)
def stub_prb(monkeypatch):
    """The PRB's LLM call: allow ALLOW, deny DENY, no rule for the rest."""
    from aiac.agent.policy_rules_builder import graph
    from aiac.policy.model.models import PolicyRule, RuleEffect

    calls = []

    def build_role_rules(role, scopes):
        calls.append([s.name for s in scopes])
        out = []
        for scope in scopes:
            tool = scope.name.split(".", 1)[1]
            if tool in ALLOW:
                out.append(PolicyRule(role=role, scope=scope, effect=RuleEffect.ALLOW))
            elif tool in DENY:
                out.append(PolicyRule(role=role, scope=scope, effect=RuleEffect.DENY))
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


def github(conn_id: str = "conn-1", host: str = "api.githubcopilot.com", tools: list[str] | None = None) -> dict:
    return {
        "connection": conn_id, "name": "GitHub", "host": host,
        "tools": None if tools is None else [{"name": t, "readOnly": t.endswith("_read")} for t in tools],
        "operations": {"issue_write": ["close", "reopen", "assign", "label", "edit", "create"]},
        "rules": [],
    }


def run(dam: FakeDam, kube: FakeKube, state: dict, token: str = TOKEN) -> dict:
    return controller.step(kube, controller.DamApi(dam.url, token), state, CATALOGUE, POLICY)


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


def test_only_the_mcp_host_and_the_tools_dam_lists_are_written(dam):
    dam.connections["agent-w"] = [github("conn-gh", tools=["issue_read", "issue_write"]),
                                  github("conn-other", host="mcp.example.com", tools=["issue_read"])]
    run(dam, FakeKube([cr("agent-w", sentry=True)]), {})
    (put,) = dam.puts()
    assert put["path"].endswith("/connections/conn-gh/tool-rules")
    assert {r["tool"] for r in put["body"]["rules"]} == {"issue_read", "issue_write"}


def test_while_dam_has_not_read_the_tools_the_whole_catalogue_is_decided(dam):
    dam.connections["agent-w"] = [github(tools=None)]
    state: dict = {}
    run(dam, FakeKube([cr("agent-w", sentry=True)]), state)
    (put,) = dam.puts()
    decided = state["agent-w"]["connections"]["conn-1"]["tools"]
    assert {n.partition(".")[0] for n in decided} == set(json.loads(CATALOGUE))
    # Only what the description grants or limits is written; the rest follows the owner's default.
    assert {r["tool"] for r in put["body"]["rules"]} < set(json.loads(CATALOGUE))


def test_a_tool_the_server_added_is_decided_too(dam):
    dam.connections["agent-w"] = [github(tools=["issue_read", "ui_get"])]
    state: dict = {}
    run(dam, FakeKube([cr("agent-w", sentry=True)]), state)
    assert "ui_get" in state["agent-w"]["connections"]["conn-1"]["tools"]


def test_a_limit_never_blocks_a_tool_that_only_reads(dam):
    """qa-signoff "never relabels issues": get_label, which only reads labels, gets no block from
    that limit and follows the owner's default."""
    dam.connections["agent-q"] = [github(tools=["issue_read", "issue_write", "get_label"])]
    run(dam, FakeKube([cr("agent-q", description=DESCRIPTIONS[1], sentry=True)]), {})
    (put,) = dam.puts()
    rules = {(r["tool"], r["operation"]): r["mode"] for r in put["body"]["rules"]}
    # "never relabels" speaks of labels, but get_label only reads them: no block, no rule.
    assert ("get_label", None) not in rules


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


@pytest.mark.parametrize("description", DESCRIPTIONS)
@pytest.mark.parametrize("tool", ["issue_read", "add_issue_comment", "issue_write.close", "issue_write.label",
                                  "merge_pull_request", "delete_repository"])
@pytest.mark.parametrize("effect,basis", [("allow", "rule"), ("deny", "rule"), ("deny", "no rule grants it")])
def test_the_reason_is_the_description_verbatim(description, tool, effect, basis):
    reason = reason_for(tool, effect, basis, description)
    assert reason and len(reason) <= 1000
    assert reason in " ".join(description.split())
    assert not MECHANISM.search(reason)
    assert "for agent" not in reason and tool not in reason


def test_the_reason_names_the_limit_that_speaks_of_the_tool():
    qa = DESCRIPTIONS[1]
    assert reason_for("issue_write.label", "deny", "rule", qa) == \
        "It never relabels issues and never changes what an issue says."
    assert reason_for("issue_write.close", "allow", "rule", qa).startswith("It reads an issue and its history")
    assert reason_for("merge_pull_request", "deny", "rule", DESCRIPTIONS[3]) == "Does not merge."
    assert reason_for("get_me", "deny", "no rule grants it", "x" * 2000) == "x" * 1000


def test_a_deny_no_limit_speaks_of_quotes_what_the_agent_does_not_another_limit():
    job = ("Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, "
           "posts comments, and hands an issue back and forth between the developer and the tester with its "
           "labels, ready for testing or needs a fix.")
    for op in ["issue_write.reopen", "issue_write.assign", "issue_write.edit", "issue_write.create"]:
        assert reason_for(op, "deny", "rule", WORKBENCH) == job
    assert reason_for("issue_write.close", "deny", "rule", WORKBENCH) == "It never closes issues."
    assert reason_for("delete_repository", "deny", "no rule grants it", WORKBENCH) == job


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
    import company_policy

    splits: list[str] = []

    def split(text, operations, agents, roles, catalog):
        splits.append(text)
        return company_policy.Split(
            role_rules=[
                company_policy.RoleRule(text="Only testers close an issue.",
                                        operations=["github-mcp.issue_write.close"], roles=["tester"]),
                company_policy.RoleRule(text="The QA sign-off agent is used by testers only.",
                                        agents=["qa-signoff"], roles=["tester"]),
            ],
            data_rules=[company_policy.DataRule(text="Personal data must not be sent to an untrusted external "
                                                     "destination.", dg_rules=["DG-001"])],
        )

    monkeypatch.setattr(company_policy, "split", split)
    monkeypatch.setattr(company_policy, "dg_catalog", lambda path: [{"id": "DG-001"}])
    kube = CompanyKube()
    enforcing = {"agent-q": {"name": "qa-signoff", "description": "Final QA review."}}
    state: dict = {}

    def step() -> None:
        nonlocal state
        state = controller.company_step(kube, FakeKeycloak(), state, json.loads(CATALOGUE), enforcing,
                                        controller.DamApi(dam.url, TOKEN),
                                        controller.DataCheckApi(data_check.url, DATA_RULES_TOKEN))

    return {"splits": splits, "kube": kube, "step": step}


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
    import company_policy

    monkeypatch.setattr(company_policy, "split", lambda *args: company_policy.Split())
    dam.policy = {"text": "Be kind.", "version": 4, "rulesVersion": None, "rules": []}
    company["step"]()
    assert data_check.held == {"version": 4, "rules": []}


def test_before_any_policy_is_saved_dam_gets_nothing_and_the_data_check_no_rules(dam, company, data_check,
                                                                                monkeypatch):
    import company_policy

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
