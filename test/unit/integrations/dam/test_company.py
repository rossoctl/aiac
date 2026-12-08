"""The company step: the company security policy split (its LLM pass stubbed) into DAM's company
rules and the data check's data rules (fakes on 127.0.0.1), with the realm roles from a fake
provider of aiac's idp layer and dg's catalogue from a fake."""

from __future__ import annotations

import json
import logging

import pytest

from aiac.agent import company_policy
from aiac.integrations.dam import company as company_module
from aiac.integrations.dam.clients import DamApi, DataCheckApi
from aiac.integrations.dam.log import LOGGER_NAME
from test.unit.integrations.dam.fakes import (
    DATA_RULES_TOKEN,
    OPERATIONS,
    SERVER_TOOLS,
    TOKEN,
    FakeCatalogue,
    FakeDam,
    FakeKube,
    FakeRealmRoles,
    github,
    mcp_tool,
)

STORY = ("Only testers close an issue, and the QA sign-off agent is used by testers only. "
         "Personal data must not be sent to an untrusted external destination.")
DATA_SENTENCE = "Personal data must not be sent to an untrusted external destination."
# The data sentence written as dg's catalogue rule DG-001 writes it.
PII_RULE = company_policy.DataRule(text=DATA_SENTENCE, regulatory_tags=["PII"], destination_categories=["external"],
                                   destination_trust_level="UNTRUSTED_EXTERNAL", event_type="external_sharing",
                                   outcome="block")


@pytest.fixture
def company(monkeypatch, dam, data_check):
    """The company step with the split's LLM pass stubbed, against the fake DAM and the fake data
    check, with a dg catalogue of one rule and the realm roles of a fake provider."""
    splits: list[str] = []
    seen_ops: list[dict] = []
    seen_roles: list[list[str]] = []

    def split(text, operations, agents, roles, catalog, vocabulary, scope=company_policy.ORGANISATION,
              policy_version=""):
        splits.append(text)
        seen_ops.append(operations)
        seen_roles.append(roles)
        return company_policy.Split(
            role_rules=[
                company_policy.RoleRule(text="Only testers close an issue.", kind="restrict",
                                        operations=["GitHub.issue_write.close"], roles=["tester"]),
                company_policy.RoleRule(text="The QA sign-off agent is used by testers only.", kind="restrict",
                                        agents=["qa-signoff"], roles=["tester"]),
            ],
            data_rules=company_policy.template(PII_RULE, scope, policy_version),
        )

    monkeypatch.setattr(company_policy, "split", split)
    kube = FakeKube([])
    roles = FakeRealmRoles(["developer", "qa-lead", "tester"])
    catalogue = FakeCatalogue()
    enforcing = {"agent-q": {"name": "qa-signoff", "description": "Final QA review."}}
    connections = [github()]
    box = {"state": {}}

    def step() -> None:
        box["state"] = company_module.company_step(kube, roles, catalogue, box["state"], connections, enforcing,
                                                   DamApi(dam.url, TOKEN), DataCheckApi(data_check.url,
                                                                                        DATA_RULES_TOKEN))

    return {"splits": splits, "kube": kube, "step": step, "connections": connections, "operations": seen_ops,
            "roles": seen_roles, "catalogue": catalogue, "box": box}


def company_puts(dam: FakeDam) -> list[dict]:
    return [r for r in dam.puts() if r["path"] == "/internal/sentry/company-rules"]


def test_the_split_writes_only_access_control_rules_to_dam(dam, company, data_check):
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    (put,) = company_puts(dam)
    assert put["auth"] == f"Bearer {TOKEN}"
    assert put["body"] == {"version": 1, "rules": [
        {"text": "Only testers close an issue.", "kind": "restrict",
         "operations": [{"host": "api.githubcopilot.com", "tool": "issue_write", "operation": "close"}],
         "agents": [], "roles": ["tester"]},
        {"text": "The QA sign-off agent is used by testers only.", "kind": "restrict", "operations": [],
         "agents": ["agent-q"], "roles": ["tester"]},
    ]}
    assert "DG-001" not in json.dumps(put["body"]) and "Personal data" not in json.dumps(put["body"])
    # The data rules go to the data check instead, with its own token.
    (written,) = data_check.puts()
    assert written["auth"] == f"Bearer {DATA_RULES_TOKEN}"
    assert written["body"] == {"version": 1, "rules": [{"text": DATA_SENTENCE, "dg_rules": ["DG-001"]}]}

    company["step"]()
    assert len(company_puts(dam)) == 1 and company["splits"] == [STORY]
    assert len(data_check.puts()) == 1


def test_the_split_takes_its_roles_from_the_realm_roles_provider(dam, company):
    """#18: the roles come only through aiac's idp layer: here a second provider, not Keycloak."""
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    assert company["roles"] == [["developer", "qa-lead", "tester"]]


def test_the_integration_has_no_keycloak_client_of_its_own():
    from pathlib import Path

    from aiac.integrations import dam

    for source in Path(dam.__file__).parent.glob("*.py"):
        code = source.read_text()
        assert "openid-connect" not in code and "client_credentials" not in code, source.name


def test_dg_unreachable_keeps_the_earlier_rules(dam, company, data_check, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    dam.policy = {**dam.policy, "text": STORY + " Developers may comment.", "version": 2}
    company["catalogue"].error = RuntimeError("dg answered 503")
    company["step"]()
    assert "company-policy-failed" in caplog.text and "dg answered 503" in caplog.text
    assert company["splits"] == [STORY], "no split without dg's catalogue"
    assert company["box"]["state"]["version"] == 1
    assert data_check.held["version"] == 1 and dam.policy["rulesVersion"] == 1

    company["catalogue"].error = None
    company["step"]()
    assert data_check.held["version"] == 2 and dam.policy["rulesVersion"] == 2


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
    monkeypatch.setattr(company_policy, "split", lambda *args, **kw: company_policy.Split())
    dam.policy = {"text": "Be kind.", "version": 4, "rulesVersion": None, "rules": []}
    company["step"]()
    assert data_check.held == {"version": 4, "rules": []}


def test_before_any_policy_is_saved_dam_gets_nothing_and_the_data_check_no_rules(dam, company, data_check,
                                                                                monkeypatch):
    monkeypatch.setattr(company_policy, "split", lambda *args, **kw: company_policy.Split())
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
    real = DamApi.company_policy
    monkeypatch.setattr(DamApi, "company_policy",
                        lambda self: {**real(self), "version": 1} if dam.policy["version"] == 2 else real(self))
    dam.policy = {**dam.policy, "version": 2}
    company["step"]()
    assert dam.policy["rulesVersion"] is None
    monkeypatch.setattr(DamApi, "company_policy", real)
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
    monkeypatch.setattr(company_policy, "split", lambda *args, **kw: company_policy.Split(role_rules=[
        company_policy.RoleRule(text="Only testers read issues.", kind="restrict", operations=["GitHub.issue_read"],
                                roles=["tester"])]))
    company["connections"][:] = [github("conn-a", tools=["issue_read"]),
                                 github("conn-b", host="ghe.example.com", tools=["issue_read"])]
    dam.policy = {"text": "Only testers read issues.", "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    (put,) = company_puts(dam)
    assert put["body"]["rules"][0]["operations"] == [
        {"host": "api.githubcopilot.com", "tool": "issue_read", "operation": None},
        {"host": "ghe.example.com", "tool": "issue_read", "operation": None}]


def test_a_change_to_aiacs_split_component_splits_the_policy_again():
    from aiac.agent.company_policy.prompts import INSTRUCTIONS

    assert INSTRUCTIONS in company_module.RENDER_COMPANY


def test_dg_catalogue_reads_dgs_api_with_its_token(monkeypatch):
    """The catalogue comes from dg's API (``company_policy.fetch_dg_catalogue``), with the token."""
    from aiac.shared.secrets import Secret

    calls = []
    monkeypatch.setattr(company_policy, "fetch_dg_catalogue",
                        lambda base, token=None, timeout=10.0: calls.append((base, token)) or {"DG-001": {}},
                        raising=False)
    assert company_module.DgCatalogue("http://dg", Secret(env="DG_API_TOKEN", _literal="t-1")).fetch() == {
        "DG-001": {}}
    assert company_module.DgCatalogue("http://dg").fetch() == {"DG-001": {}}
    assert calls == [("http://dg", "t-1"), ("http://dg", None)]


def test_each_company_rule_is_written_with_its_kind(company, dam, monkeypatch):
    """A "may" sentence is a grant, an "only" sentence a restrict: DAM gets each rule's kind."""
    grant = "Developers and testers may label issues."
    monkeypatch.setattr(company_policy, "split", lambda *args, **kw: company_policy.Split(role_rules=[
        company_policy.RoleRule(text=grant, kind="grant", operations=["GitHub.issue_write.label"],
                                roles=["developer", "tester"]),
        company_policy.RoleRule(text="Only testers close an issue.", kind="restrict",
                                operations=["GitHub.issue_write.close"], roles=["tester"])]))
    dam.policy = {"text": grant + " Only testers close an issue.", "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    (put,) = company_puts(dam)
    assert [(r["text"], r["kind"]) for r in put["body"]["rules"]] == [
        (grant, "grant"), ("Only testers close an issue.", "restrict")]
    company["step"]()
    assert len(company_puts(dam)) == 1, "DAM holds them, kind and all"


def test_rules_dam_holds_without_a_kind_are_written_again(company, dam):
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    dam.policy = {**dam.policy, "rules": [{k: v for k, v in r.items() if k != "kind"} for r in dam.policy["rules"]]}
    company["step"]()
    assert len(company_puts(dam)) == 2 and company["splits"] == [STORY]


# --- data rules written from text, as the data check takes them ------------------------------------

def written(*drafts: company_policy.DataRule, scope=company_policy.ORGANISATION) -> company_policy.Split:
    return company_policy.Split(data_rules=[r for d in drafts for r in company_policy.template(d, scope)])


def test_a_written_rule_that_is_a_catalogue_rule_is_written_as_its_id():
    catalogue = FakeCatalogue().rules
    assert company_module.data_rules(written(PII_RULE), catalogue) == (
        [{"text": DATA_SENTENCE, "dg_rules": ["DG-001"]}], [])
    # With no event type, or in an Agent's scope, it is still that rule.
    plain = PII_RULE.model_copy(update={"event_type": ""})
    assert company_module.data_rules(written(plain, scope=company_policy.agent_scope("qa")), catalogue)[0] == [
        {"text": DATA_SENTENCE, "dg_rules": ["DG-001"]}]


@pytest.mark.parametrize("update", [
    {"destination_categories": ["external", "public"]},
    {"unless_roles": ["tester"]},
    {"transformations": ["RAW"]},
    {"outcome": "mask"},
    {"event_type": "internal_sharing"},
])
def test_a_sentence_with_a_rule_the_catalogue_has_not_is_not_written_to_the_data_check(update):
    rules, not_enforced = company_module.data_rules(written(PII_RULE.model_copy(update=update)),
                                                    FakeCatalogue().rules)
    assert rules == [] and not_enforced == [DATA_SENTENCE]


def test_a_sentence_is_written_whole_or_not_at_all():
    other = PII_RULE.model_copy(update={"regulatory_tags": ["PHI"]})
    assert company_module.data_rules(written(PII_RULE, other), FakeCatalogue().rules) == ([], [DATA_SENTENCE])


def test_a_split_saved_before_rules_were_written_from_text_is_kept_as_it_is():
    old = company_policy.Split(data_rules=[{"text": DATA_SENTENCE, "dg_rules": ["DG-001"]}])
    assert company_module.data_rules(old, {}) == ([{"text": DATA_SENTENCE, "dg_rules": ["DG-001"]}], [])


def test_the_split_is_given_dgs_vocabulary_and_its_version(dam, company, monkeypatch):
    seen = []
    monkeypatch.setattr(company_policy, "split", lambda text, ops, agents, roles, cat, vocabulary, scope=None,
                        policy_version="": seen.append((vocabulary, scope, policy_version)) or company_policy.Split())
    dam.policy = {"text": STORY, "version": 3, "rulesVersion": None, "rules": []}
    company["step"]()
    assert seen == [(company["catalogue"].vocabulary(), None, "3")]


def test_dgs_vocabulary_unreadable_keeps_the_earlier_rules(dam, company, data_check, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    dam.policy = {"text": STORY, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    dam.policy = {**dam.policy, "text": STORY + " Developers may comment.", "version": 2}
    company["catalogue"].vocabulary_error = company_policy.DgVocabularyUnavailable("no schema")
    company["step"]()
    assert "company-policy-failed" in caplog.text and "no schema" in caplog.text
    assert company["splits"] == [STORY] and data_check.held["version"] == 1


def test_a_sentence_the_data_check_cannot_enforce_is_logged(dam, company, data_check, caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    sentence = "Email addresses must never be posted to GitHub."
    rule = company_policy.DataRule(text=sentence, entity_types=["EMAIL"], destination_types=["github"],
                                   outcome="block")
    monkeypatch.setattr(company_policy, "split", lambda *a, **k: written(rule))
    dam.policy = {"text": sentence, "version": 1, "rulesVersion": None, "rules": []}
    company["step"]()
    assert data_check.held == {"version": 1, "rules": []}
    (line,) = [r.getMessage() for r in caplog.records if "data-rules-not-enforced" in r.getMessage()]
    assert json.loads(line)["sentences"] == [sentence]


def test_dg_catalogue_reads_dgs_vocabulary_from_its_sources_with_the_token(monkeypatch):
    from aiac.shared.secrets import Secret

    calls = []
    monkeypatch.setattr(company_policy, "fetch_dg_vocabulary",
                        lambda schema, entities, token=None: calls.append((schema, entities, token)) or "v")
    dg = company_module.DgCatalogue("http://dg", Secret(env="DG_API_TOKEN", _literal="t-1"), "/s.json", "http://e")
    assert dg.vocabulary() == "v" and calls == [("/s.json", "http://e", "t-1")]
