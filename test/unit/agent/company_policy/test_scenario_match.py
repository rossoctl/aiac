"""Unit tests for the scenarios' ``match`` checker (``scenario_match``): its semantics on small
cases, and, with ``DG_REPO``, every scenario's own expected output meeting its ``match``."""

from __future__ import annotations

import pytest

from test.unit.agent.company_policy import scenarios
from test.unit.agent.company_policy.scenario_match import holds, merged, mismatches, normal

ORG = {"kind": "organisation"}


def rule(text="S.", **fields) -> dict:
    out = {"source_text": text, "rule_decision": {"enforcement_type": fields.pop("outcome", "block")}}
    data = {k: fields.pop(k) for k in ("regulatory_tags", "list_of_entities", "classification_level") if k in fields}
    if "category" in fields:
        data["entities"] = [{"category": fields.pop("category")}]
    if data:
        out["data_items"] = [data]
    dest = {f"data_destination_{k}": fields.pop(k) for k in ("types", "categories") if k in fields}
    if dest:
        out["data_destinations"] = [dest]
    return {**out, **fields}


def test_the_normal_form_adds_the_scopes_agent():
    agent = {"kind": "agent", "processing_agents": ["qa"]}
    assert normal(rule(regulatory_tags=["PII"]), agent) == {
        "source_text": "S.",
        "regulatory_tags": ["PII"],
        "processing_agents": ["qa"],
        "enforcement_type": "block",
    }


def test_rules_differing_in_one_list_merge():
    a, b = normal(rule(list_of_entities=["PCN"]), ORG), normal(rule(list_of_entities=["CVV"]), ORG)
    assert merged([a, b]) == [{**a, "list_of_entities": ["PCN", "CVV"]}]
    c = normal(rule(regulatory_tags=["PII"]), ORG)
    assert len(merged([a, c])) == 2


@pytest.mark.parametrize(
    ("constraint", "value", "ok"),
    [
        ({"equals": ["A", "B"]}, ["B", "A"], True),
        ({"equals": ["A"]}, ["A", "B"], False),
        ({"includes": ["A"], "within": ["A", "B"]}, ["A", "B"], True),
        ({"includes": ["A"], "within": ["A", "B"]}, ["A", "C"], False),
        ({"includes_any": ["A", "B"], "within": ["A", "B", "C"]}, ["C", "B"], True),
        ({"includes_any": ["A", "B"], "within": ["A", "B", "C"]}, ["C"], False),
        ({"optional": True, "within": ["x"]}, "x", True),
        ({"optional": True, "within": ["x"]}, "y", False),
        ({"absent": True}, "y", False),
    ],
)
def test_constraints(constraint, value, ok):
    assert holds(constraint, value) is ok


def test_an_alternative_requires_the_fields_it_does_not_name_absent():
    match = {
        "rules": {
            "R1": {
                "data": [{"regulatory_tags": {"equals": ["PII"]}}],
                "destination": [{}],
                "enforcement_type": {"equals": "block"},
            }
        }
    }
    assert mismatches(match, ORG, [rule(regulatory_tags=["PII"])], [], []) == []
    assert mismatches(match, ORG, [rule(regulatory_tags=["PII"], list_of_entities=["EMAIL"])], [], [])
    assert mismatches(match, ORG, [rule(regulatory_tags=["PII"], types=["github"])], [], [])
    assert mismatches(match, ORG, [], [], []), "a missing rule"
    assert mismatches(match, ORG, [rule(regulatory_tags=["PII"])] * 2 + [rule(classification_level="X")], [], [])


def test_unclear_and_elsewhere():
    match = {
        "rules": {},
        "unclear": {"must_report": [["A.", "B."]], "may_report": ["A.", "B."]},
        "elsewhere": {"must_route": [{"text": "Only testers close an issue.", "to": "access_control"}]},
    }
    assert mismatches(match, ORG, [], [("B.", "why")], ["Only testers close an issue"]) == []
    assert mismatches(match, ORG, [], [], ["Only testers close an issue"])
    assert mismatches(match, ORG, [], [("B.", "why"), ("C.", "why")], ["Only testers close an issue"])
    assert mismatches(match, ORG, [], [("B.", " ")], ["Only testers close an issue"])
    assert mismatches(match, ORG, [], [("B.", "why")], [])
    assert mismatches({"rules": {}}, ORG, [], [("B.", "why")], [])


def test_every_scenarios_expected_output_meets_its_match():
    data = scenarios.fixture()
    assert len(data["scenarios"]) == 46
    for s in data["scenarios"]:
        reported = [(u["text"], u["reason"]) for u in s["expected_unclear"]]
        routed = [r["text"] for r in s.get("expected_elsewhere") or []]
        assert mismatches(s["match"], s["scope"], s["expected_rules"], reported, routed) == [], s["id"]


def test_every_scenarios_expected_rules_pass_the_splits_own_check_against_dgs_schema():
    """The split's check (``errors_of``), with dg's own schema and entity list, takes every rule the
    review expects, so a rule the check refuses is never one the scenarios ask for."""
    from aiac.agent.company_policy import errors_of, fetch_dg_vocabulary

    root = scenarios.repo()
    vocabulary = fetch_dg_vocabulary(str(root / scenarios.SCHEMA), str(root / scenarios.ENTITIES))
    data = scenarios.fixture()
    for s in data["scenarios"]:
        _, agents, roles = scenarios.facts(s, data["environment"])
        for expected in s["expected_rules"]:
            assert errors_of(expected, vocabulary, scope=s["scope"], agents=agents, roles=roles) == [], s["id"]
