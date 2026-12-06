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
                if fake.put_status != 200:
                    return self._answer(fake.put_status, {"error": "invalid_rules", "message": "rule 3: bad mode"})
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

    get, put = dam.requests
    assert (get["method"], get["path"], get["auth"]) == ("GET", "/internal/sentry/agents/agent-w/tool-rules",
                                                         f"Bearer {TOKEN}")
    assert put["path"] == "/internal/sentry/agents/agent-w/connections/conn-1/tool-rules"
    assert put["auth"] == f"Bearer {TOKEN}"
    rules = {(r["tool"], r["operation"]): r for r in put["body"]["rules"]}
    assert set(put["body"]) == {"rules"}
    assert set(rules) == {("issue_read", None), ("add_issue_comment", None), ("search_issues", None),
                          *(("issue_write", op) for op in ("assign", "close", "create", "edit", "label", "reopen"))}
    assert ("issue_write", None) not in rules
    assert rules[("issue_read", None)]["mode"] == "allow"
    assert rules[("issue_write", "label")]["mode"] == "allow"
    assert rules[("issue_write", "close")]["mode"] == "block"
    assert rules[("issue_write", "assign")]["mode"] == "block"
    assert rules[("search_issues", None)]["mode"] == "block"
    assert all(set(r) == {"tool", "operation", "mode", "reason"} for r in rules.values())

    # The reasons are the description's own sentences, verbatim.
    assert rules[("issue_write", "close")]["reason"] == "It never closes issues."
    assert rules[("add_issue_comment", None)]["reason"].startswith("It reads and summarizes issues, posts comments")
    assert rules[("issue_write", "assign")]["reason"] == WORKBENCH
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
    run(dam, FakeKube([cr("agent-w", sentry=True)]), {})
    (put,) = dam.puts()
    assert len({r["tool"] for r in put["body"]["rules"]}) == len(json.loads(CATALOGUE))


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
