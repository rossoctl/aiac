"""The reviewed policy-text scenarios of lab-data-governance #394, live: each scenario's sentence run
through the split with the real LLM (``LLM_*``) and dg's own vocabulary, its output checked with the
scenario's ``match`` (``scenario_match``).

Tagged ``llm``; skips cleanly without ``LLM_BASE_URL``, ``LLM_MODEL`` and ``LLM_API_KEY``, or
without ``DG_REPO`` (a lab-data-governance checkout with the fixture). With
``POLICY_TEXT_RESULTS`` set to a directory, each scenario's output is written there as
``<id>.json``, for a run's report."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from aiac.agent.company_policy import checked, fetch_dg_vocabulary, split
from test.unit.agent.company_policy import scenarios
from test.unit.agent.company_policy.scenario_match import mismatches

pytestmark = pytest.mark.llm

IDS = range(1, 47)


@pytest.fixture(scope="module")
def world():
    if not all(os.environ.get(k) for k in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY")):
        pytest.skip("needs LLM_BASE_URL, LLM_MODEL and LLM_API_KEY")
    root = scenarios.repo()
    data = scenarios.fixture()
    return {
        "scenarios": {s["id"]: s for s in data["scenarios"]},
        "environment": data["environment"],
        "vocabulary": fetch_dg_vocabulary(str(root / scenarios.SCHEMA), str(root / scenarios.ENTITIES)),
        "catalogue": scenarios.catalogue(),
    }


@pytest.mark.parametrize("scenario_id", IDS, ids=[f"s{i:02d}" for i in IDS])
def test_scenario(world, scenario_id):
    s = world["scenarios"][scenario_id]
    operations, agents, roles = scenarios.facts(s, world["environment"])
    found = split(
        s["text"],
        operations,
        agents,
        roles,
        world["catalogue"],
        world["vocabulary"],
        s["scope"],
        policy_version=f"scenario-{scenario_id}",
    )
    found = checked(found, operations, agents, roles)
    reported = [(u.text, u.reason) for u in found.unclear] + [(m.split(": ", 1)[-1], m) for m in found.unmatched]
    problems = mismatches(s["match"], s["scope"], found.data_rules, reported, [r.text for r in found.role_rules])
    out = os.environ.get("POLICY_TEXT_RESULTS")
    if out:
        Path(out).mkdir(parents=True, exist_ok=True)
        (Path(out) / f"{scenario_id:02d}.json").write_text(
            json.dumps(
                {
                    "id": scenario_id,
                    "text": s["text"],
                    "passed": not problems,
                    "problems": problems,
                    "split": found.model_dump(),
                },
                indent=1,
            )
        )
    assert problems == [], json.dumps(found.model_dump(), indent=1)
