"""The Sentry on DAM onboarder's company policy and operations, on the demo's story.

Run from the aiac root: ``.venv/bin/pytest demo/dam/test_company_policy.py -p no:cacheprovider``.
The demo's tests live beside it, not under ``test/``, because the repo's tests must not depend on
``demo/``. ``test_split_the_story_policy`` calls the real LLM (``LLM_*``) and skips without it.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import company_policy  # noqa: E402
from onboard_dam_agent import scopes_of  # noqa: E402

# The demo's GitHub Connection as DAM's internal Sentry API lists it: the tools it read from the
# server and the operations it names for them.
GITHUB = {
    "connection": "conn-1", "name": "GitHub", "host": "api.githubcopilot.com",
    "tools": [
        {"name": "issue_read", "readOnly": True,
         "description": "Get information about a specific issue in a GitHub repository."},
        {"name": "issue_write", "readOnly": False,
         "description": "Create a new or update an existing issue in a GitHub repository."},
        {"name": "add_issue_comment", "readOnly": False,
         "description": "Add a comment to a specific issue in a GitHub repository."},
        {"name": "search_issues", "readOnly": True, "description": "Search for issues in GitHub repositories."},
        {"name": "delete_repository", "readOnly": False, "description": "Delete a GitHub repository."},
    ],
    "operations": {"issue_write": ["close", "reopen", "assign", "label", "edit", "create"]},
}
OPS = {f"GitHub.{n}": m["description"] for n, m in scopes_of(GITHUB).items()}
AGENTS = {
    "issue-workbench": "Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, posts comments, and hands an issue back and forth between the developer and the tester with its labels, ready for testing or needs a fix. It never closes issues.",
    "qa-signoff": "Final QA review. It reads an issue and its history, posts the sign-off comment, and closes the issue as completed, or as not planned. It never relabels issues and never changes what an issue says.",
}
ROLES = ["developer", "tester"]
DG = {"DG-001", "DG-002", "DG-004"}
STORY = ("Developers and testers may read issues, comment on them and label them. Only testers close an issue, "
         "and the QA sign-off agent is used by testers only. Personal data and restricted data must not be sent "
         "to an untrusted external destination.")


def test_issue_write_is_decided_per_operation():
    names = [n for n in OPS if n.startswith("GitHub.issue_write")]
    assert sorted(names) == [f"GitHub.issue_write.{op}" for op in ("assign", "close", "create", "edit", "label", "reopen")]
    assert "GitHub.issue_write" not in OPS
    assert "GitHub.add_issue_comment" in OPS


def test_a_rule_naming_what_does_not_exist_is_not_enforced_in_part():
    found = company_policy.Split(
        role_rules=[
            company_policy.RoleRule(text="Only testers close an issue.", operations=["GitHub.issue_write.close"], roles=["tester"]),
            company_policy.RoleRule(text="Only admins delete.", operations=["GitHub.delete_repository"], roles=["admin"]),
            company_policy.RoleRule(text="Bots never merge.", operations=["GitHub.merge"], roles=["tester"]),
        ],
        data_rules=[
            company_policy.DataRule(text="PII stays inside.", dg_rules=["DG-001"]),
            company_policy.DataRule(text="Secrets stay inside.", dg_rules=["DG-999"]),
        ],
    )
    out = company_policy.checked(found, OPS, AGENTS, ROLES, DG)
    assert [r.text for r in out.role_rules] == ["Only testers close an issue."]
    assert [r.text for r in out.data_rules] == ["PII stays inside."]
    assert out.unmatched == ["Only admins delete.", "Bots never merge.", "Secrets stay inside."]


def test_an_empty_policy_is_no_rules_without_an_llm_call():
    assert company_policy.split("  ", OPS, AGENTS, ROLES, []) == company_policy.Split()


@pytest.mark.llm
def test_split_the_story_policy():
    if not all(os.environ.get(k) for k in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY")):
        pytest.skip("needs LLM_BASE_URL, LLM_MODEL and LLM_API_KEY")
    catalog = company_policy.dg_catalog(str(HERE.parents[2] / "lab-data-governance/data_governance/risk/rules/_policy_data/rules_source.json"))
    found = company_policy.checked(company_policy.split(STORY, OPS, AGENTS, ROLES, catalog), OPS, AGENTS, ROLES,
                                   {r["id"] for r in catalog})
    assert found.unmatched == []
    by_ops = {frozenset(r.operations): r for r in found.role_rules if r.operations}
    close = [r for ops, r in by_ops.items() if "GitHub.issue_write.close" in ops]
    assert close and close[0].roles == ["tester"]
    assert any(r.agents == ["qa-signoff"] and r.roles == ["tester"] for r in found.role_rules)
    base = [r for r in found.role_rules if "GitHub.add_issue_comment" in r.operations]
    assert base and sorted(base[0].roles) == ROLES and "GitHub.issue_write.label" in base[0].operations
    assert any("DG-001" in r.dg_rules for r in found.data_rules)
