"""The agent policy step: each Agent's own policy split (a fake LLM at the split's seam, the real
quote, kind and name checks) into DAM's agent policy rules and the data check's data rules for that
Agent (fakes on 127.0.0.1), with the realm roles from a fake provider and dg's catalogue from a
fake."""

from __future__ import annotations

import json
import logging
import sys

import pytest

from aiac.agent.company_policy import DataRule, RoleRule, Unclear
from aiac.agent.company_policy.models import Draft, Quote
from aiac.integrations.dam import agent_policy as agent_module
from aiac.integrations.dam.clients import DamApi, DataCheckApi
from aiac.integrations.dam.log import LOGGER_NAME
from test.unit.integrations.dam.fakes import (
    DATA_RULES_TOKEN,
    TOKEN,
    FakeCatalogue,
    FakeKube,
    FakeRealmRoles,
    cr,
    github,
    mcp_tool,
)
from test.unit.integrations.dam.helpers import service

SEAM = sys.modules["aiac.agent.company_policy.split"]

CLOSE = "Only testers close an issue from this agent."
LABEL = "Developers may label issues."
DATA = "Personal data must not be sent to an untrusted external destination."
POLICY = f"{CLOSE} {LABEL} {DATA}"
QA = "Final QA review."
CLOSE_OP = {"host": "api.githubcopilot.com", "tool": "issue_write", "operation": "close"}
LABEL_OP = {"host": "api.githubcopilot.com", "tool": "issue_write", "operation": "label"}


def answer_for(text: str) -> Draft:
    """What the fake LLM finds in POLICY (and in any text that holds its sentences)."""
    rules: list = []
    if CLOSE in text:
        rules.append(RoleRule(text=CLOSE, kind="restrict", operations=["GitHub.issue_write.close"], roles=["tester"]))
    if LABEL in text:
        rules.append(RoleRule(text=LABEL, kind="grant", operations=["GitHub.issue_write.label"], roles=["developer"]))
    data = [DataRule(text=DATA, regulatory_tags=["PII"], destination_categories=["external"],
                     destination_trust_level="UNTRUSTED_EXTERNAL", outcome="block")] if DATA in text else []
    return Draft(role_rules=rules, data_rules=data,
                 unclear=[] if rules or data else [Unclear(text=text, reason="no rule")])


@pytest.fixture
def llm(monkeypatch):
    """The split's LLM seam, faked: ``answer`` maps the policy text to the Split it answers (a quote's
    retry answers ``quote``); every call's facts are recorded, and ``error`` makes it fail."""
    box = {"answer": answer_for, "calls": [], "error": None, "quote": ""}

    def call(messages, schema=Draft):
        if box["error"] is not None:
            raise box["error"]
        if schema is Quote:
            return Quote(text=box["quote"])
        facts, text = messages[1].content.removeprefix("Facts:\n").split("\n\nPolicy:\n")
        box["calls"].append({"text": text, **json.loads(facts)})
        return box["answer"](text)

    monkeypatch.setattr(SEAM, "_split_call", call)
    return box


@pytest.fixture
def world(dam, data_check, llm):
    """Two Agents with Sentry on (workbench with GitHub, qa-signoff with a Tracker), and a step."""
    kube = FakeKube([])
    roles = FakeRealmRoles(["developer", "tester"])
    catalogue = FakeCatalogue()
    enforcing = {"agent-w": {"id": "agent-w", "name": "workbench", "description": "Works on issues."},
                 "agent-q": {"id": "agent-q", "name": "qa-signoff", "description": QA}}
    seen = {"agent-w": [github()],
            "agent-q": [github("conn-t", host="mcp.tracker.example", name="Tracker", tools=["issue_read"],
                               operations={})]}
    box = {"policies": {}, "retry": 60.0}

    def step() -> None:
        agent_module.agent_policy_step(kube, roles, catalogue, box["policies"], enforcing, seen,
                                       DamApi(dam.url, TOKEN), DataCheckApi(data_check.url, DATA_RULES_TOKEN),
                                       retry_seconds=box["retry"])

    return {"kube": kube, "roles": roles, "catalogue": catalogue, "enforcing": enforcing, "seen": seen,
            "box": box, "step": step}


def saved(dam, agent_id: str, text: str, version: int) -> None:
    """The owner saves a version of the Agent's policy in DAM."""
    dam.agent_policies[agent_id] = {**dam.agent_policy(agent_id), "text": text, "version": version}


def test_an_agents_rules_reach_dam_and_its_data_rules_the_data_check_scoped_to_it(world, dam, data_check, llm):
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    (put,) = dam.agent_rule_puts()
    assert put["path"] == "/internal/sentry/agents/agent-w/policy-rules" and put["auth"] == f"Bearer {TOKEN}"
    assert put["body"] == {"version": 1, "rules": [
        {"text": CLOSE, "kind": "restrict", "operations": [CLOSE_OP], "roles": ["tester"]},
        {"text": LABEL, "kind": "grant", "operations": [LABEL_OP], "roles": ["developer"]},
    ]}
    assert "DG-001" not in json.dumps(put["body"])
    (data,) = data_check.puts("/v1/data-rules/agents/agent-w")
    assert data["auth"] == f"Bearer {DATA_RULES_TOKEN}"
    assert data_check.agents["agent-w"] == {"version": 1, "rules": [{"text": DATA, "dg_rules": ["DG-001"]}]}
    assert data_check.held is None, "the company's data rules are left alone"
    # Split once, against that Agent alone: its own operations, and it as the only agent.
    (call,) = llm["calls"]
    assert call["text"] == POLICY and call["agents"] == {"workbench": "Works on issues."}
    # In that Agent's scope: its data rules carry it.
    assert call["policy_scope"] == {"kind": "agent", "processing_agents": ["workbench"]}
    (rule,) = world["box"]["policies"]["agent-w"]["split"]["data_rules"]
    assert rule["processing_agents"] == [{"agent_name": "workbench"}] and rule["source_text"] == DATA
    assert all(op.startswith("GitHub.") for op in call["operations"]) and "Tracker.issue_read" not in call[
        "operations"]
    assert call["roles"] == ["developer", "tester"]
    # qa-signoff has no policy yet: nothing for it in DAM, and empty data rules.
    assert dam.agent_rule_puts("agent-q") == []
    assert data_check.agents["agent-q"] == {"version": 0, "rules": []}


def test_a_rule_naming_another_agent_or_its_operations_is_refused(world, dam, data_check, llm, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    other = "The QA sign-off agent is used by testers only."
    theirs = "Only testers read the tracker."
    llm["answer"] = lambda text: Draft(role_rules=[
        RoleRule(text=other, kind="restrict", agents=["qa-signoff"], roles=["tester"]),
        RoleRule(text=theirs, kind="restrict", operations=["Tracker.issue_read"], roles=["tester"]),
        RoleRule(text=CLOSE, kind="restrict", operations=["GitHub.issue_write.close"], roles=["tester"])])
    saved(dam, "agent-w", f"{other} {theirs} {CLOSE}", 1)
    world["step"]()
    (put,) = dam.agent_rule_puts("agent-w")
    assert [r["text"] for r in put["body"]["rules"]] == [CLOSE]
    split = next(json.loads(r.getMessage()) for r in caplog.records if '"agent-policy-split", "agent": "agent-w"' in r.getMessage())
    assert split["agent"] == "agent-w" and split["unmatched"] == [other, theirs]


def test_grant_and_restrict_are_classified_and_an_unclear_kind_is_reported(world, dam, llm, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    vague = "Testers handle closing."
    llm["answer"] = lambda text: Draft(role_rules=[
        RoleRule(text=vague, kind="unclear", operations=["GitHub.issue_write.close"], roles=["tester"]),
        *answer_for(text).role_rules])
    saved(dam, "agent-w", f"{vague} {CLOSE} {LABEL}", 1)
    world["step"]()
    (put,) = dam.agent_rule_puts("agent-w")
    assert [(r["text"], r["kind"]) for r in put["body"]["rules"]] == [(CLOSE, "restrict"), (LABEL, "grant")]
    split = next(json.loads(r.getMessage()) for r in caplog.records if '"agent-policy-split", "agent": "agent-w"' in r.getMessage())
    assert split["unmatched"] == [f"kind unclear: {vague}"]


def test_version_0_writes_nothing_to_dam_and_empty_data_rules_with_no_llm(world, dam, data_check, llm):
    world["step"]()
    world["step"]()
    assert dam.agent_rule_puts() == []
    assert data_check.agents == {"agent-w": {"version": 0, "rules": []}, "agent-q": {"version": 0, "rules": []}}
    assert len(data_check.puts()) == 2, "written once each"
    assert llm["calls"] == []


def test_a_change_splits_again_and_nothing_else_does(world, dam, llm):
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    world["step"]()
    assert len(llm["calls"]) == 1 and len(dam.agent_rule_puts("agent-w")) == 1

    saved(dam, "agent-w", f"{CLOSE} {DATA}", 2)  # new text
    world["step"]()
    assert len(llm["calls"]) == 2 and dam.agent_policies["agent-w"]["rulesVersion"] == 2

    saved(dam, "agent-w", f"{CLOSE} {DATA}", 3)  # the same text, a new version
    world["step"]()
    assert len(llm["calls"]) == 3 and dam.agent_policies["agent-w"]["rulesVersion"] == 3

    world["seen"]["agent-w"][0]["tools"].append(mcp_tool("list_issues"))  # a new tool
    world["step"]()
    assert len(llm["calls"]) == 4 and "GitHub.list_issues" in llm["calls"][-1]["operations"]

    world["roles"].roles.append("qa-lead")  # a new realm role
    world["step"]()
    assert len(llm["calls"]) == 5 and llm["calls"][-1]["roles"] == ["developer", "tester", "qa-lead"]

    world["step"]()
    assert len(llm["calls"]) == 5, "no change, no split"
    assert world["kube"].agent_policies[-1]["agent-w"]["version"] == 3, "the split is kept in the state"


def test_rules_the_holders_lost_are_written_again_without_the_llm(world, dam, data_check, llm):
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    dam.agent_policies["agent-w"] = {**dam.agent_policies["agent-w"], "rules": []}  # DAM lost them
    data_check.agents.pop("agent-w")  # the data check restarted
    world["step"]()
    assert len(llm["calls"]) == 1
    assert [p["body"]["version"] for p in dam.agent_rule_puts("agent-w")] == [1, 1]
    assert len(dam.agent_policies["agent-w"]["rules"]) == 2
    assert data_check.agents["agent-w"] == {"version": 1, "rules": [{"text": DATA, "dg_rules": ["DG-001"]}]}

    # A restart: the split comes back from the state; nothing is split again.
    world["box"]["policies"] = world["kube"].load_agent_policies()
    dam.agent_policies["agent-w"] = {**dam.agent_policies["agent-w"], "rulesVersion": None, "rules": []}
    world["step"]()
    assert len(llm["calls"]) == 1 and len(dam.agent_rule_puts("agent-w")) == 3


def test_a_stale_version_is_left_to_the_next_loop(world, dam, llm, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    saved(dam, "agent-w", POLICY, 2)
    real = DamApi.agent_policy
    monkeypatch.setattr(DamApi, "agent_policy", lambda self, i: {**real(self, i), "version": 1}
                        if i == "agent-w" else real(self, i))
    world["step"]()  # DAM read version 1, then the owner saved version 2: 409
    assert "agent-policy-rules-stale" in caplog.text
    assert dam.agent_policies["agent-w"]["rulesVersion"] is None
    monkeypatch.setattr(DamApi, "agent_policy", real)
    world["step"]()
    assert dam.agent_policies["agent-w"]["rulesVersion"] == 2 and len(llm["calls"]) == 2


def test_one_agents_failure_stops_no_other_agent(world, dam, data_check, llm, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    saved(dam, "agent-w", POLICY, 1)
    saved(dam, "agent-q", CLOSE, 1)
    llm["answer"] = lambda text: (_ for _ in ()).throw(RuntimeError("llm down")) if text == POLICY else Draft(
        role_rules=[RoleRule(text=CLOSE, kind="restrict", roles=["tester"])])
    world["step"]()
    assert dam.agent_rule_puts("agent-w") == [] and "agent-w" not in data_check.agents
    (put,) = dam.agent_rule_puts("agent-q")
    assert put["body"]["rules"] == [{"text": CLOSE, "kind": "restrict", "operations": [], "roles": ["tester"]}]
    failed = [json.loads(r.getMessage()) for r in caplog.records if '"agent-policy-failed"' in r.getMessage()]
    assert [(f["agent"], f["error"], f["detail"]) for f in failed] == [("agent-w", "RuntimeError", "llm down")]

    # The failed split waits for the retry period; then it is tried again.
    llm["answer"] = answer_for
    world["step"]()
    assert dam.agent_rule_puts("agent-w") == []
    world["box"]["retry"] = 0.0
    world["step"]()
    assert len(dam.agent_rule_puts("agent-w")) == 1


def test_a_failed_split_keeps_the_agents_earlier_rules(world, dam, data_check, llm):
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    saved(dam, "agent-w", CLOSE, 2)
    llm["error"] = RuntimeError("llm down")
    world["step"]()
    assert dam.agent_policies["agent-w"]["rulesVersion"] == 1 and len(dam.agent_policies["agent-w"]["rules"]) == 2
    assert data_check.agents["agent-w"]["version"] == 1


def test_dam_refusing_one_agent_stops_no_other(world, dam, data_check, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    dam.agent_policy_status["agent-q"] = 409  # Sentry turned off between the listing and the read
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    assert len(dam.agent_rule_puts("agent-w")) == 1 and "agent-q" not in data_check.agents
    assert '"agent-policy-failed", "agent": "agent-q"' in caplog.text


def test_dg_unreachable_fails_the_split_closed(world, dam, llm, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    world["catalogue"].error = RuntimeError("dg answered 503")
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    assert llm["calls"] == [] and dam.agent_rule_puts() == [] and "dg answered 503" in caplog.text


def test_an_agent_turned_off_is_dropped_from_the_state(world, dam):
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    assert set(world["box"]["policies"]) == {"agent-w", "agent-q"}
    world["enforcing"].pop("agent-q")
    world["step"]()
    assert set(world["kube"].agent_policies[-1]) == {"agent-w"}


def test_the_logs(world, dam, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    saved(dam, "agent-w", POLICY, 1)
    world["step"]()
    events = [json.loads(r.getMessage()) for r in caplog.records]
    mine = [(e["event"], e.get("agent")) for e in events if e.get("agent") == "agent-w"]
    assert mine == [("agent-policy-splitting", "agent-w"), ("agent-policy-split", "agent-w"),
                    ("agent-policy-rules-written", "agent-w"), ("agent-data-rules-written", "agent-w")]
    written = next(e for e in events if e["event"] == "agent-policy-rules-written")
    assert written == {"event": "agent-policy-rules-written", "agent": "agent-w", "version": 1, "rules": 2,
                       "reason": "split"}
    assert TOKEN not in caplog.text and DATA_RULES_TOKEN not in caplog.text


def test_a_loop_keeps_company_and_agent_rules_and_reads_the_roles_once(monkeypatch, dam, data_check, stub_prb):
    dam.connections["agent-w"] = [github(tools=["issue_read", "issue_write"])]
    dam.policy = {"text": "Only testers close an issue.", "version": 1, "rulesVersion": None, "rules": []}
    saved(dam, "agent-w", CLOSE, 1)
    svc = service(monkeypatch, dam, data_check, FakeKube([cr("agent-w", sentry=True)]))
    assert svc.run_once()
    assert svc.splits == ["Only testers close an issue.", CLOSE]
    assert dam.agent_policies["agent-w"]["rulesVersion"] == 1
    assert data_check.agents["agent-w"] == {"version": 1, "rules": []}
    assert svc.roles.calls == 1, "the company step and the agent policies share one read a loop"


def test_the_company_step_failing_does_not_stop_the_agent_policies(monkeypatch, dam, data_check, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    dam.connections["agent-w"] = [github(tools=["issue_read"])]
    saved(dam, "agent-w", CLOSE, 1)
    svc = service(monkeypatch, dam, data_check, FakeKube([cr("agent-w", sentry=True)]))
    monkeypatch.setattr(DamApi, "company_policy", lambda self: (_ for _ in ()).throw(OSError("dam half down")))
    assert svc.run_once()
    assert "company-policy-unavailable" in caplog.text
    assert dam.agent_policies["agent-w"]["rulesVersion"] == 1
