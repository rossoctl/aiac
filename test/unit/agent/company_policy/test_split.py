"""Unit tests for the Company Policy Splitter (``aiac.agent.company_policy``).

No live LLM in the unit lane: the split's seam (``split._split_call``) is patched, as a fake LLM,
to observe the messages it is handed and to answer with chosen rules (``Draft``) and, for a quote's
retry, chosen quotes (``Quote``). ``test_split_the_story_policy`` calls the real LLM (``LLM_*``), is tagged
``llm`` and skips cleanly without it. The data rules' own tests are in ``test_data_rules.py``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from aiac.agent import company_policy
from aiac.agent.company_policy import (
    DataRule,
    RoleRule,
    Split,
    checked,
    classified,
    quoted,
    refused,
    split,
    unclear,
)
from aiac.agent.company_policy.models import Draft, Quote, Unclear
from aiac.agent.company_policy.prompts import INSTRUCTIONS, REQUOTE_INSTRUCTIONS, build_split_messages
from test.unit.agent.company_policy.vocabulary import DG_001, VOCABULARY

_SEAM = "aiac.agent.company_policy.split._split_call"

# A GitHub MCP server's operations, as a platform would name them: issue_write decided per operation.
OPS = {
    "GitHub.issue_read": "Get information about a specific issue in a GitHub repository.",
    **{
        f"GitHub.issue_write.{op}": f"{op} through issue_write"
        for op in ("close", "reopen", "assign", "label", "edit", "create")
    },
    "GitHub.add_issue_comment": "Add a comment to a specific issue in a GitHub repository.",
    "GitHub.search_issues": "Search for issues in GitHub repositories.",
    "GitHub.delete_repository": "Delete a GitHub repository.",
}
AGENTS = {
    "issue-workbench": "Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, posts comments, and hands an issue back and forth between the developer and the tester with its labels, ready for testing or needs a fix. It never closes issues.",
    "qa-signoff": "Final QA review. It reads an issue and its history, posts the sign-off comment, and closes the issue as completed, or as not planned. It never relabels issues and never changes what an issue says.",
}
ROLES = ["developer", "tester"]
# dg's catalogue as fetch_dg_catalogue gives it.
CATALOGUE = {"DG-001": DG_001}
FACTS = (OPS, AGENTS, ROLES, CATALOGUE, VOCABULARY)
STORY = (
    "Developers and testers may read issues, comment on them and label them. Only testers close an issue, "
    "and the QA sign-off agent is used by testers only. Personal data and restricted data must not be sent "
    "to an untrusted external destination."
)


def test_a_rule_naming_what_does_not_exist_is_not_enforced_in_part():
    written = {"source_text": "PII stays inside.", "data_items": [{"regulatory_tags": ["PII"]}]}
    found = Split(
        role_rules=[
            RoleRule(
                text="Only testers close an issue.",
                kind="restrict",
                operations=["GitHub.issue_write.close"],
                roles=["tester"],
            ),
            RoleRule(
                text="Only admins delete.", kind="restrict", operations=["GitHub.delete_repository"], roles=["admin"]
            ),
            RoleRule(text="Bots never merge.", kind="restrict", operations=["GitHub.merge"], roles=["tester"]),
            RoleRule(text="QA is for testers.", kind="restrict", agents=["qa-bot"], roles=["tester"]),
            RoleRule(text="Anyone comments.", kind="restrict", operations=["GitHub.add_issue_comment"], roles=[]),
        ],
        data_rules=[written],
        unmatched=["Be kind."],
    )
    out = checked(found, OPS, AGENTS, ROLES)
    assert [r.text for r in out.role_rules] == ["Only testers close an issue."]
    assert out.data_rules == [written], "data rules were checked by the split"
    assert out.unmatched == [
        "Be kind.",
        "Only admins delete.",
        "Bots never merge.",
        "QA is for testers.",
        "Anyone comments.",
    ]


def test_an_empty_policy_is_no_rules_without_an_llm_call():
    with patch(_SEAM) as seam:
        assert split("  ", *FACTS) == Split()
    seam.assert_not_called()


def test_split_hands_the_seam_the_policy_and_its_facts():
    answer = Draft(unclear=[Unclear(text=STORY, reason="r")])
    with patch(_SEAM, return_value=answer) as seam:
        assert split(STORY, *FACTS) == Split(unclear=[Unclear(text=STORY, reason="r")])
    (messages,) = seam.call_args.args
    assert messages == build_split_messages(STORY, *FACTS, company_policy.ORGANISATION)


def test_the_prompt_lists_the_facts_the_catalogue_by_id_and_dgs_vocabulary():
    system, human = build_split_messages(STORY, *FACTS, company_policy.agent_scope("qa-signoff"))
    assert system.content == INSTRUCTIONS
    facts_text, policy = human.content.removeprefix("Facts:\n").split("\n\nPolicy:\n")
    assert policy == STORY
    facts = json.loads(facts_text)
    assert facts["operations"] == OPS and facts["agents"] == AGENTS and facts["roles"] == ROLES
    assert facts["policy_scope"] == {"kind": "agent", "processing_agents": ["qa-signoff"]}
    assert facts["data_governance_catalogue"] == [{"id": "DG-001", **DG_001}]
    # The vocabulary is the one given, as data: its values, not a list kept in the prompt.
    assert facts["dg_vocabulary"] == {
        **VOCABULARY.for_prompt(),
        "outcomes": ["block", "mask", "redact", "require_approval", "escalate"],
    }


def test_the_component_exports_its_models_and_calls():
    assert set(company_policy.__all__) == {
        "KIND_UNCLEAR",
        "NOT_A_DG_RULE",
        "NOT_VERBATIM",
        "ORGANISATION",
        "OUTCOMES",
        "DataRule",
        "DgCatalogueUnavailable",
        "DgVocabulary",
        "DgVocabularyUnavailable",
        "RoleRule",
        "Split",
        "Unclear",
        "agent_scope",
        "checked",
        "classified",
        "errors_of",
        "fetch_dg_catalogue",
        "fetch_dg_vocabulary",
        "quoted",
        "refused",
        "split",
        "template",
        "unclear",
        "vocabulary_of",
    }


COMPOUND = "Only testers close an issue, and the QA sign-off agent is used by testers only."
CLOSE = RoleRule(
    text="Only testers close an issue", kind="restrict", operations=["GitHub.issue_write.close"], roles=["tester"]
)
QA = RoleRule(
    text="the QA sign-off agent is used by testers only.", kind="restrict", agents=["qa-signoff"], roles=["tester"]
)


def fake_llm(*rules: RoleRule | DataRule, unclear: list[Unclear] | None = None, quotes: list[str] = ()):
    """The split's LLM seam answering the split with these rules and each quote's retry, in turn,
    with these quotes."""
    answer = Draft(
        role_rules=[r for r in rules if isinstance(r, RoleRule)],
        data_rules=[r for r in rules if isinstance(r, DataRule)],
        unclear=unclear or [],
    )
    retries = iter(quotes)

    def call(messages, schema=Draft):
        return answer if schema is Draft else Quote(text=next(retries))

    return patch(_SEAM, side_effect=call)


def retries(seam) -> list:
    """The messages of each quote's retry the seam was handed."""
    return [c.args[0] for c in seam.call_args_list if c.args[1:] == (Quote,)]


def test_two_rules_from_one_compound_sentence_keep_their_own_clauses():
    with fake_llm(CLOSE, QA):
        found = split(STORY, *FACTS)
    assert [r.text for r in found.role_rules] == [
        "Only testers close an issue",
        "the QA sign-off agent is used by testers only.",
    ]


def test_a_verbatim_clause_is_kept_with_no_retry():
    data = DataRule(
        text="Personal data and restricted data must not be sent to an untrusted external destination.",
        regulatory_tags=["PII"],
        destination_categories=["external"],
        destination_trust_level="UNTRUSTED_EXTERNAL",
        outcome="block",
    )
    with fake_llm(CLOSE, data) as seam:
        found = split(STORY, *FACTS)
    assert found.role_rules == [CLOSE] and [r["source_text"] for r in found.data_rules] == [data.text]
    assert seam.call_count == 1 and retries(seam) == []


def test_a_clause_differing_only_in_whitespace_is_quoted_as_the_policy_writes_it_with_no_retry():
    policy = "Only testers close\nan issue, and the QA sign-off agent is used by testers only."
    with fake_llm() as seam:
        (rule,) = quoted(Split(role_rules=[CLOSE]), policy).role_rules
    assert rule.text == "Only testers close\nan issue"
    seam.assert_not_called()


def test_a_clause_that_is_not_verbatim_is_asked_for_again_and_the_verbatim_retry_is_kept():
    paraphrase = CLOSE.model_copy(update={"text": "Issues may be closed only by testers"})
    with fake_llm(paraphrase, QA, quotes=["Only testers close an issue"]) as seam:
        found = split(STORY, *FACTS)
    assert found.role_rules == [CLOSE, QA] and found.unmatched == [] and found.unclear == []
    # One retry, for that rule alone, handed the policy and the text that was not verbatim.
    (retry,) = retries(seam)
    system, human = retry
    assert system.content == REQUOTE_INSTRUCTIONS
    assert STORY in human.content and "Issues may be closed only by testers" in human.content
    assert "GitHub.issue_write.close" in human.content and "qa-signoff" not in human.content


def test_a_retry_that_is_still_not_verbatim_refuses_the_rule_and_reports_it():
    paraphrase = CLOSE.model_copy(update={"text": "Issues may be closed only by testers"})
    data = DataRule(
        text="No PII leaves.", regulatory_tags=["PII"], destination_categories=["external"], outcome="block"
    )
    with fake_llm(paraphrase, QA, data, quotes=["Testers alone close issues", "PII never leaves"]) as seam:
        found = split(STORY, *FACTS)
    assert found.role_rules == [QA] and found.data_rules == []
    assert found.unmatched == ["not quoted verbatim: Issues may be closed only by testers"]
    assert [(u.text, u.reason.split(":")[0]) for u in found.unclear] == [("No PII leaves.", "not quoted verbatim")]
    assert refused("x") == "not quoted verbatim: x"
    # Once more per rule, never a second retry.
    assert len(retries(seam)) == 2


def test_an_empty_retry_refuses_the_rule():
    invented = RoleRule(text="Admins merge.", kind="grant", operations=["GitHub.delete_repository"], roles=["tester"])
    with fake_llm(CLOSE, invented, quotes=[""]):
        found = split(STORY, *FACTS)
    assert found.role_rules == [CLOSE] and found.unmatched == ["not quoted verbatim: Admins merge."]


def test_no_sentence_is_ever_guessed():
    source = "".join(p.read_text() for p in Path(company_policy.__file__).parent.glob("*.py"))
    for gone in ("_sentence_of", "_sentences", "_stem", "_words", "whole_sentence"):
        assert gone not in source
    assert "whole_sentence" not in json.dumps(Split.model_json_schema())


LABEL = RoleRule(
    text="Developers and testers may read issues, comment on them and label them",
    kind="grant",
    operations=["GitHub.issue_read", "GitHub.add_issue_comment", "GitHub.issue_write.label"],
    roles=["developer", "tester"],
)


def test_each_role_rule_keeps_the_kind_the_model_classified():
    with fake_llm(LABEL, CLOSE, QA):
        found = split(STORY, *FACTS)
    assert [(r.text, r.kind) for r in found.role_rules] == [
        ("Developers and testers may read issues, comment on them and label them", "grant"),
        ("Only testers close an issue", "restrict"),
        ("the QA sign-off agent is used by testers only.", "restrict"),
    ]
    assert found.unmatched == []


def test_a_rule_whose_kind_is_unclear_is_refused_and_reported_never_guessed():
    vague = RoleRule(
        text="Only testers close an issue", kind="unclear", operations=["GitHub.issue_write.close"], roles=["tester"]
    )
    kindless = RoleRule(text="the QA sign-off agent is used by testers only.", agents=["qa-signoff"], roles=["tester"])
    with fake_llm(LABEL, vague, kindless) as seam:
        found = split(STORY, *FACTS)
    assert found.role_rules == [LABEL]
    assert found.unmatched == [
        "kind unclear: Only testers close an issue",
        "kind unclear: the QA sign-off agent is used by testers only.",
    ]
    assert seam.call_count == 1, "no retry for a kind: it is refused"
    assert unclear("x") == "kind unclear: x"


def test_a_kind_the_model_answers_with_another_word_is_unclear():
    assert RoleRule.model_validate({"text": "t", "kind": "deny", "roles": ["tester"]}).kind == "unclear"
    assert RoleRule.model_validate({"text": "t", "kind": None, "roles": ["tester"]}).kind == "unclear"
    assert RoleRule.model_validate({"text": "t", "roles": ["tester"]}).kind == "unclear"
    assert RoleRule.model_validate({"text": "t", "kind": "grant", "roles": ["tester"]}).kind == "grant"
    schema = Split.model_json_schema()["$defs"]["RoleRule"]["properties"]["kind"]
    assert schema["enum"] == ["grant", "restrict", "unclear"] and "Never guess" in schema["description"]


def test_a_verbatim_rule_of_unclear_kind_is_refused_after_its_quote():
    paraphrase = RoleRule(text="Testers alone close issues", operations=["GitHub.issue_write.close"], roles=["tester"])
    with fake_llm(paraphrase, quotes=["Only testers close an issue"]):
        found = split(STORY, *FACTS)
    assert found.role_rules == [] and found.unmatched == ["kind unclear: Only testers close an issue"]


def test_checked_refuses_a_rule_with_no_kind_too():
    out = checked(Split(role_rules=[CLOSE.model_copy(update={"kind": "unclear"}), LABEL]), OPS, AGENTS, ROLES)
    assert out.role_rules == [LABEL] and out.unmatched == ["kind unclear: Only testers close an issue"]
    assert classified(Split(role_rules=[LABEL])).role_rules == [LABEL]


def test_the_prompt_asks_for_the_kind_from_may_and_only():
    assert "kind grant" in INSTRUCTIONS and "kind restrict" in INSTRUCTIONS
    assert '"may"' in INSTRUCTIONS and '"only"' in INSTRUCTIONS and "give unclear" in INSTRUCTIONS
    assert "one agent's" in INSTRUCTIONS


@pytest.mark.llm
def test_split_the_story_policy():
    if not all(os.environ.get(k) for k in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY")):
        pytest.skip("needs LLM_BASE_URL, LLM_MODEL and LLM_API_KEY")
    found = checked(split(STORY, *FACTS), OPS, AGENTS, ROLES)
    assert found.unmatched == [] and found.unclear == []
    close = [r for r in found.role_rules if "GitHub.issue_write.close" in r.operations]
    assert close and close[0].roles == ["tester"]
    qa = [r for r in found.role_rules if r.agents == ["qa-signoff"] and r.roles == ["tester"]]
    assert qa
    # One compound sentence, two rules: each quotes its own clause of it.
    assert close[0].text in COMPOUND and qa[0].text in COMPOUND and close[0].text != qa[0].text
    assert all(r.text in STORY for r in found.role_rules)
    assert all(r["source_text"] in STORY for r in found.data_rules)
    base = [r for r in found.role_rules if "GitHub.add_issue_comment" in r.operations]
    assert base and sorted(base[0].roles) == ROLES and "GitHub.issue_write.label" in base[0].operations
    # "Only testers close an issue" restricts; "Developers and testers may ... label them" grants.
    assert close[0].kind == "restrict" and qa[0].kind == "restrict"
    assert base[0].kind == "grant"
    assert sorted(json.dumps(r["data_items"]) for r in found.data_rules) == [
        '[{"classification_level": "RESTRICTED"}]',
        '[{"regulatory_tags": ["PII"]}]',
    ]
