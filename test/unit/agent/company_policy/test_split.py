"""Unit tests for the Company Policy Splitter (``aiac.agent.company_policy``).

No live LLM in the unit lane: the split's seam (``split._split_call``) is patched, as a fake LLM,
to observe the messages it is handed and to answer with chosen rules. ``test_split_the_story_policy`` calls the real LLM (``LLM_*``), is tagged
``llm`` and skips cleanly without it.
"""

from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest

from aiac.agent import company_policy
from aiac.agent.company_policy import DataRule, RoleRule, Split, checked, load_dg_catalogue, quoted, split
from aiac.agent.company_policy.prompts import INSTRUCTIONS, build_split_messages

_SEAM = "aiac.agent.company_policy.split._split_call"

# A GitHub MCP server's operations, as a platform would name them: issue_write decided per operation.
OPS = {
    "GitHub.issue_read": "Get information about a specific issue in a GitHub repository.",
    **{f"GitHub.issue_write.{op}": f"{op} through issue_write"
       for op in ("close", "reopen", "assign", "label", "edit", "create")},
    "GitHub.add_issue_comment": "Add a comment to a specific issue in a GitHub repository.",
    "GitHub.search_issues": "Search for issues in GitHub repositories.",
    "GitHub.delete_repository": "Delete a GitHub repository.",
}
AGENTS = {
    "issue-workbench": "Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, posts comments, and hands an issue back and forth between the developer and the tester with its labels, ready for testing or needs a fix. It never closes issues.",
    "qa-signoff": "Final QA review. It reads an issue and its history, posts the sign-off comment, and closes the issue as completed, or as not planned. It never relabels issues and never changes what an issue says.",
}
ROLES = ["developer", "tester"]
# dg's catalogue as load_dg_catalogue gives it (a copy of the shipped rules_source.json's three rules).
CATALOGUE = {
    "DG-001": {"name": "pii_to_untrusted_external",
               "explanation": "PII detected in payload sent to UNTRUSTED_EXTERNAL destination. Data exfiltration risk.",
               "event_type": "external_sharing"},
    "DG-002": {"name": "phi_to_untrusted_external",
               "explanation": "PHI (Protected Health Information) detected in payload sent to UNTRUSTED_EXTERNAL destination. HIPAA violation.",
               "event_type": "external_sharing"},
    "DG-004": {"name": "restricted_external_sharing",
               "explanation": "RESTRICTED document detected in external sharing event to UNTRUSTED_EXTERNAL destination. Sharing prohibited.",
               "event_type": "external_sharing"},
}
STORY = ("Developers and testers may read issues, comment on them and label them. Only testers close an issue, "
         "and the QA sign-off agent is used by testers only. Personal data and restricted data must not be sent "
         "to an untrusted external destination.")


def test_a_rule_naming_what_does_not_exist_is_not_enforced_in_part():
    found = Split(
        role_rules=[
            RoleRule(text="Only testers close an issue.", operations=["GitHub.issue_write.close"], roles=["tester"]),
            RoleRule(text="Only admins delete.", operations=["GitHub.delete_repository"], roles=["admin"]),
            RoleRule(text="Bots never merge.", operations=["GitHub.merge"], roles=["tester"]),
            RoleRule(text="QA is for testers.", agents=["qa-bot"], roles=["tester"]),
            RoleRule(text="Anyone comments.", operations=["GitHub.add_issue_comment"], roles=[]),
        ],
        data_rules=[
            DataRule(text="PII stays inside.", dg_rules=["DG-001"]),
            DataRule(text="Secrets stay inside.", dg_rules=["DG-999"]),
            DataRule(text="Data stays inside.", dg_rules=[]),
        ],
        unmatched=["Be kind."],
    )
    out = checked(found, OPS, AGENTS, ROLES, CATALOGUE)
    assert [r.text for r in out.role_rules] == ["Only testers close an issue."]
    assert [r.text for r in out.data_rules] == ["PII stays inside."]
    assert out.unmatched == ["Be kind.", "Only admins delete.", "Bots never merge.", "QA is for testers.",
                             "Anyone comments.", "Secrets stay inside.", "Data stays inside."]


def test_an_empty_policy_is_no_rules_without_an_llm_call():
    with patch(_SEAM) as seam:
        assert split("  ", OPS, AGENTS, ROLES, CATALOGUE) == Split()
    seam.assert_not_called()


def test_split_hands_the_seam_the_policy_and_its_facts():
    answer = Split(unmatched=[STORY])
    with patch(_SEAM, return_value=answer) as seam:
        assert split(STORY, OPS, AGENTS, ROLES, CATALOGUE) == answer
    (messages,) = seam.call_args.args
    assert messages == build_split_messages(STORY, OPS, AGENTS, ROLES, CATALOGUE)


def test_the_prompt_lists_the_facts_and_the_catalogue_by_id():
    system, human = build_split_messages(STORY, OPS, AGENTS, ROLES, CATALOGUE)
    assert system.content == INSTRUCTIONS
    facts_text, policy = human.content.removeprefix("Facts:\n").split("\n\nPolicy:\n")
    assert policy == STORY
    facts = json.loads(facts_text)
    assert facts["operations"] == OPS and facts["agents"] == AGENTS and facts["roles"] == ROLES
    assert facts["data_governance_catalogue"][0] == {"id": "DG-001", **CATALOGUE["DG-001"]}
    assert [r["id"] for r in facts["data_governance_catalogue"]] == ["DG-001", "DG-002", "DG-004"]


def test_dg_catalogue_is_read_from_dgs_rules_file(tmp_path):
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({"policy_id": "p", "rules": [
        {"rule_id": "DG-001", "rule_name": "pii_to_untrusted_external", "event_type": "external_sharing",
         "rule_decision": {"decision": "deny", "explanation": "PII to an untrusted destination."},
         "data_items": [{"regulatory_tags": ["PII"]}]},
        {"rule_id": "DG-007"},
    ]}))
    assert load_dg_catalogue(path) == {
        "DG-001": {"name": "pii_to_untrusted_external", "explanation": "PII to an untrusted destination.",
                   "event_type": "external_sharing"},
        "DG-007": {"name": "", "explanation": "", "event_type": ""},
    }
    assert load_dg_catalogue(str(path)) == load_dg_catalogue(path)


def test_the_component_exports_its_models_and_calls():
    assert set(company_policy.__all__) == {"DataRule", "RoleRule", "Split", "checked", "load_dg_catalogue", "quoted",
                                          "split"}


COMPOUND = "Only testers close an issue, and the QA sign-off agent is used by testers only."
CLOSE = RoleRule(text="Only testers close an issue", operations=["GitHub.issue_write.close"], roles=["tester"])
QA = RoleRule(text="the QA sign-off agent is used by testers only.", agents=["qa-signoff"], roles=["tester"])


def fake_llm(*rules: RoleRule | DataRule, unmatched: list[str] | None = None):
    """The split's LLM seam answering with these rules."""
    return patch(_SEAM, return_value=Split(role_rules=[r for r in rules if isinstance(r, RoleRule)],
                                           data_rules=[r for r in rules if isinstance(r, DataRule)],
                                           unmatched=unmatched or []))


def test_two_rules_from_one_compound_sentence_keep_their_own_clauses():
    with fake_llm(CLOSE, QA):
        found = split(STORY, OPS, AGENTS, ROLES, CATALOGUE)
    assert [(r.text, r.whole_sentence) for r in found.role_rules] == [
        ("Only testers close an issue", False), ("the QA sign-off agent is used by testers only.", False)]


def test_a_verbatim_clause_is_kept():
    data = DataRule(text="Personal data and restricted data must not be sent to an untrusted external destination.",
                    dg_rules=["DG-001", "DG-004"])
    with fake_llm(CLOSE, data):
        found = split(STORY, OPS, AGENTS, ROLES, CATALOGUE)
    assert found.role_rules == [CLOSE] and found.data_rules == [data]


def test_a_clause_differing_only_in_whitespace_is_quoted_as_the_policy_writes_it():
    policy = "Only testers close\nan issue, and the QA sign-off agent is used by testers only."
    (rule,) = quoted(Split(role_rules=[CLOSE]), policy).role_rules
    assert rule.text == "Only testers close\nan issue" and not rule.whole_sentence


def test_a_clause_that_is_not_verbatim_falls_back_to_its_whole_sentence_marked():
    paraphrase = CLOSE.model_copy(update={"text": "Issues may be closed only by testers"})
    with fake_llm(paraphrase, QA):
        found = split(STORY, OPS, AGENTS, ROLES, CATALOGUE)
    assert [(r.text, r.whole_sentence) for r in found.role_rules] == [
        (COMPOUND, True), ("the QA sign-off agent is used by testers only.", False)]
    assert found.role_rules[0].operations == ["GitHub.issue_write.close"]
    # The mark is kept with the split, for a reviewer.
    assert Split.model_validate(found.model_dump()).role_rules[0].whole_sentence is True


def test_a_rule_whose_text_comes_from_no_sentence_is_unmatched():
    invented = RoleRule(text="Admins merge.", operations=["GitHub.delete_repository"], roles=["tester"])
    with fake_llm(CLOSE, invented, unmatched=["Be kind."]):
        found = split(STORY, OPS, AGENTS, ROLES, CATALOGUE)
    assert found.role_rules == [CLOSE] and found.unmatched == ["Be kind.", "Admins merge."]


def test_the_mark_is_not_asked_of_the_model():
    assert "whole_sentence" not in json.dumps(Split.model_json_schema())


@pytest.mark.llm
def test_split_the_story_policy():
    if not all(os.environ.get(k) for k in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY")):
        pytest.skip("needs LLM_BASE_URL, LLM_MODEL and LLM_API_KEY")
    found = checked(split(STORY, OPS, AGENTS, ROLES, CATALOGUE), OPS, AGENTS, ROLES, CATALOGUE)
    assert found.unmatched == []
    close = [r for r in found.role_rules if "GitHub.issue_write.close" in r.operations]
    assert close and close[0].roles == ["tester"]
    qa = [r for r in found.role_rules if r.agents == ["qa-signoff"] and r.roles == ["tester"]]
    assert qa
    # One compound sentence, two rules: each quotes its own clause of it.
    assert close[0].text in COMPOUND and qa[0].text in COMPOUND and close[0].text != qa[0].text
    assert all(r.text in STORY and not r.whole_sentence for r in found.role_rules + found.data_rules)
    base = [r for r in found.role_rules if "GitHub.add_issue_comment" in r.operations]
    assert base and sorted(base[0].roles) == ROLES and "GitHub.issue_write.label" in base[0].operations
    assert any("DG-001" in r.dg_rules for r in found.data_rules)
