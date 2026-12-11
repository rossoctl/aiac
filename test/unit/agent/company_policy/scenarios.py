"""The reviewed policy-text scenarios of lab-data-governance #394, and the facts the split is given
for them, read from a lab-data-governance checkout named by ``DG_REPO`` (its fixture, dg's rule
schema, entity list and shipped catalogue). Nothing here is copied from dg: without ``DG_REPO``
the tests that need it skip."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

FIXTURE = "tests/risk/rules/fixtures/policy_text/scenarios.json"
SCHEMA = "data_governance/risk/rules/schema/policy.schema.json"
ENTITIES = "data_governance/processors/classification/_config_data/EntityTypesForTokenClassification_with_tags.csv"
CATALOGUE = "data_governance/risk/rules/_policy_data/rules_source.json"

# A GitHub MCP server's operations, as in test_split, so that an access-control sentence has its
# operations.
OPERATIONS = {
    "GitHub.issue_read": "Get information about a specific issue in a GitHub repository.",
    **{
        f"GitHub.issue_write.{op}": f"{op} through issue_write"
        for op in ("close", "reopen", "assign", "label", "edit", "create")
    },
    "GitHub.add_issue_comment": "Add a comment to a specific issue in a GitHub repository.",
}
# The fixture's agents, with a description each (the fixture names them only).
AGENT_DESCRIPTIONS = {
    "qa-signoff": "Final QA review: reads an issue and its history, posts the sign-off comment and closes the issue.",
    "issue-workbench": "Helps the team work on issues: reads, summarizes and comments on issues.",
    "support-bot": "The support agent: answers customers' support requests.",
}


def repo() -> Path:
    root = os.environ.get("DG_REPO", "").strip()
    if not root or not (Path(root) / FIXTURE).is_file():
        pytest.skip("needs DG_REPO, a lab-data-governance checkout with the policy-text scenarios")
    return Path(root)


def fixture() -> dict:
    return json.loads((repo() / FIXTURE).read_text())


def catalogue() -> dict:
    """dg's shipped catalogue, as fetch_dg_catalogue gives it."""
    rules = json.loads((repo() / CATALOGUE).read_text())["rules"]
    return {
        r["rule_id"]: {
            "name": r["rule_name"],
            "explanation": r["rule_decision"]["explanation"],
            "event_type": r.get("event_type") or "",
            "data_items": r.get("data_items") or [],
            "data_destinations": r.get("data_destinations") or [],
            "enforcement": r["rule_decision"].get("enforcement_type") or "",
        }
        for r in rules
    }


def facts(scenario: dict, environment: dict) -> tuple[dict, dict, list[str]]:
    """The operations, agents and roles the split is given for a scenario: for an agent's policy, that
    agent alone."""
    roles = sorted({r for p in environment["people"].values() for r in p["user_roles"]})
    names = scenario["scope"].get("processing_agents") or environment["agents"]
    return OPERATIONS, {n: AGENT_DESCRIPTIONS.get(n, n) for n in names}, roles
