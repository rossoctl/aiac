"""dg's destination catalogue filled from DAM's Connections (s-and-p-team/dam#31): the entries the
sync writes from the Connections of the agents with Sentry on, through dg's catalogue API faked at
its HTTP boundary (127.0.0.1), and the loop that keeps them current."""

from __future__ import annotations

import json
import logging

import pytest

from aiac.integrations.dam import destinations
from aiac.integrations.dam.clients import DamError, DgApi
from aiac.integrations.dam.destinations import DestinationTypes
from aiac.integrations.dam.log import LOGGER_NAME
from test.unit.integrations.dam.fakes import DG_TOKEN, FakeDg, FakeKube, cr, github
from test.unit.integrations.dam.helpers import service

# As Sentry's chart configures them for the demo.
TYPES = DestinationTypes.parse(json.dumps({"templates": {"github-app": "github", "slack-bot": "slack"},
                                           "hosts": {"githubcopilot.com": "github"}}))
ENFORCING = {"agent-w": {"name": "workbench"}, "agent-q": {"name": "qa-signoff"}}


def entry(host: str, *types: str) -> dict:
    return {"host_pattern": host, "data_destination_types": list(types) or ["unknown"],
            "data_destination_category": "external", "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
            "source": "dam"}


@pytest.fixture
def sync(dg: FakeDg):
    api = DgApi(dg.url, DG_TOKEN)
    seen = {"agent-w": [github()], "agent-q": [github("conn-t", host="mcp.tracker.example", name="Tracker")]}
    box = {"enforcing": dict(ENFORCING), "seen": seen}

    def run() -> bool:
        return destinations.sync(api, box["enforcing"], box["seen"], TYPES)

    box["run"] = run
    return box


def test_one_untrusted_external_entry_for_each_host_a_connection_calls(dg, sync):
    assert sync["run"]()
    # GitHub's MCP server is a custom MCP server Template: its type comes from its host's domain.
    assert dg.of("dam") == [entry("api.githubcopilot.com", "github"), entry("mcp.tracker.example")]
    (put,) = dg.puts("/risk/destinations/dam")
    assert put["auth"] == f"Bearer {DG_TOKEN}"


def test_the_type_comes_from_the_template_first():
    assert TYPES.type_of("github-app", "ghe.example.com") == "github"
    assert TYPES.type_of("custom-mcp-none", "api.githubcopilot.com") == "github"
    assert TYPES.type_of("custom-mcp-none", "copilot.githubcopilot.com") == "github"
    assert TYPES.type_of("custom-mcp-none", "notgithubcopilot.com") == "unknown"
    assert TYPES.type_of(None, "mcp.example.com") == "unknown"
    assert DestinationTypes().type_of("github-app", "api.githubcopilot.com") == "unknown", "no table, no type"


def test_nothing_changed_writes_nothing(dg, sync):
    sync["run"]()
    assert not sync["run"]()
    assert len(dg.puts()) == 1


def test_a_changed_connection_changes_its_entry_and_a_deleted_one_drops_it(dg, sync, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    sync["run"]()
    sync["seen"]["agent-q"] = [github("conn-t", host="mcp2.tracker.example", name="Tracker")]  # its URL changed
    sync["run"]()
    assert [e["host_pattern"] for e in dg.of("dam")] == ["api.githubcopilot.com", "mcp2.tracker.example"]
    sync["seen"]["agent-q"] = []  # the Connection deleted
    sync["run"]()
    assert dg.of("dam") == [entry("api.githubcopilot.com", "github")]
    last = [json.loads(r.getMessage()) for r in caplog.records if "destinations-written" in r.getMessage()][-1]
    assert last["removed"] == ["mcp2.tracker.example"]
    sync["seen"]["agent-w"] = []
    sync["run"]()
    assert dg.of("dam") == []


def test_an_agent_turned_off_takes_its_hosts_with_it(dg, sync):
    sync["run"]()
    sync["enforcing"].pop("agent-q")
    sync["run"]()
    assert [e["host_pattern"] for e in dg.of("dam")] == ["api.githubcopilot.com"]


def test_the_operators_entries_are_never_touched(dg, sync):
    sync["run"]()
    assert dg.of("operator") == [FakeDg.OPERATOR_ENTRY]
    assert all(r["path"] == "/risk/destinations/dam" for r in dg.puts())


def test_a_host_inside_the_cluster_gets_no_entry(dg, sync):
    sync["seen"]["agent-q"] = [github("c1", host="mcp-server"), github("c2", host="mcp.tools.svc.cluster.local"),
                               github("c3", host="10.43.0.12"), github("c4", host="mcp.tools.svc")]
    sync["run"]()
    assert [e["host_pattern"] for e in dg.of("dam")] == ["api.githubcopilot.com"]


def test_two_connections_on_one_host_give_one_entry_with_the_known_type(dg, sync):
    sync["seen"]["agent-q"] = [github("conn-x", host="API.githubcopilot.com.", template="custom-mcp-oauth")]
    sync["seen"]["agent-w"] = [github("conn-y", host="ghe.example.com", template="github-app"),
                               github("conn-z", host="ghe.example.com", template="custom-mcp-none")]
    sync["run"]()
    assert dg.of("dam") == [entry("api.githubcopilot.com", "github"), entry("ghe.example.com", "github")]


def test_it_waits_until_every_agents_connections_were_read(dg, sync):
    """After a restart, an agent DAM could not list yet would otherwise drop its hosts."""
    sync["seen"].pop("agent-q")
    assert not sync["run"]()
    assert dg.puts() == []


def test_the_entries_never_trust_and_never_make_internal(dg, sync):
    sync["run"]()
    for e in dg.of("dam"):
        assert e["data_destination_category"] == "external"
        assert e["data_destination_trust_level"] == "UNTRUSTED_EXTERNAL"


def test_a_refused_write_raises_for_the_loop(dg, sync, monkeypatch):
    monkeypatch.setattr(destinations, "TRUST_LEVEL", "TRUSTED_PARTNER")
    with pytest.raises(DamError) as err:
        sync["run"]()
    assert err.value.status == 422 and dg.of("dam") == []


def test_the_loop_fills_the_catalogue_and_survives_dg_down(monkeypatch, dam, dg, stub_prb, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    dam.connections["agent-w"] = [github(tools=["issue_read"])]
    svc = service(monkeypatch, dam, dg, FakeKube([cr("agent-w", sentry=True)]),
                  AIAC_DAM_DESTINATION_TYPES='{"hosts": {"githubcopilot.com": "github"}}')
    assert svc.run_once()
    assert dg.of("dam") == [entry("api.githubcopilot.com", "github")]

    dam.connections["agent-w"] = []
    dg.stop()
    assert svc.run_once(), "dg down stops neither the onboarding nor DAM's rules"
    assert "destinations-unavailable" in caplog.text
