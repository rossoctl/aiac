"""The loop end to end on the fakes: onboarding then the company step, the state restored after a
restart, and the entry point's config check."""

from __future__ import annotations

import json
import logging

from aiac.integrations.dam import __main__ as entry
from aiac.integrations.dam.log import LOGGER_NAME
from test.unit.integrations.dam.fakes import FakeKube, cr, github
from test.unit.integrations.dam.helpers import ENV, service

COMPANY = "Only testers close an issue."


def test_a_loop_onboards_then_keeps_the_company_rules(monkeypatch, dam, dg, stub_prb):
    dam.connections["agent-w"] = [github(tools=["issue_read", "issue_write"])]
    dam.policy = {"text": COMPANY, "version": 1, "rulesVersion": None, "rules": []}
    kube = FakeKube([cr("agent-w", sentry=True)])
    svc = service(monkeypatch, dam, dg, kube)
    assert svc.run_once()
    assert [p["path"] for p in dam.puts()] == ["/internal/sentry/agents/agent-w/connections/conn-1/tool-rules",
                                               "/internal/sentry/company-rules"]
    assert dg.organisation["rules"] == [] and dg.organisation["policy"]["version"] == "1"
    assert [e["host_pattern"] for e in dg.of("dam")] == ["api.githubcopilot.com"]
    assert svc.roles.calls == 1

    # A restart: the state comes back from the store; nothing is decided or split again.
    again = service(monkeypatch, dam, dg, kube)
    again.load()
    assert again.run_once()
    assert len(stub_prb) == 1 and again.splits == []
    assert len(dam.puts()) == 2


def test_the_company_step_failing_does_not_stop_the_onboarding(monkeypatch, dam, dg, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    dam.connections["agent-w"] = [github(tools=["issue_read"])]
    dam.policy = {"text": COMPANY, "version": 1, "rulesVersion": None, "rules": []}
    svc = service(monkeypatch, dam, dg, FakeKube([cr("agent-w", sentry=True)]))

    def down():
        raise OSError("keycloak down")

    svc.roles.role_names = down
    assert svc.run_once(), "the Agent resources were listed and DAM answered"
    assert svc.agents["agent-w"]["status"] == "decided"
    assert "company-policy-unavailable" in caplog.text and "keycloak down" in caplog.text


def test_the_kubernetes_api_failing_is_a_loop_error(monkeypatch, dam, dg, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    kube = FakeKube([])

    def down():
        raise OSError("apiserver down")

    kube.agents = down
    svc = service(monkeypatch, dam, dg, kube)
    assert svc.run_once() is False
    assert "loop-error" in caplog.text


def test_the_entry_point_refuses_to_start_without_its_settings(monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    monkeypatch.setattr(entry, "_configure_logging", lambda: None)  # leave the session's logging alone
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    for name in ("AIAC_DAM_TOKEN_FILE", "AIAC_DAM_DATA_CHECK_TOKEN_FILE", "KEYCLOAK_CLIENT_SECRET_FILE"):
        monkeypatch.delenv(name, raising=False)
    assert entry.main(["run"]) == 2
    line = json.loads(caplog.records[-1].getMessage())
    assert line["event"] == "config-invalid" and "AIAC_DAM_API_URL is not set" in line["problems"]
    assert entry.main(["nonsense"]) == 2


def test_the_decide_dev_tool(monkeypatch, tmp_path, capsys, stub_prb):
    (tmp_path / "agent.json").write_text(json.dumps(cr("agent-w")))
    (tmp_path / "conn.json").write_text(json.dumps(github(tools=["issue_read", "issue_write"])))
    out = tmp_path / "decisions.json"
    assert entry.main(["decide", "--agent-json", str(tmp_path / "agent.json"),
                       "--connection-json", str(tmp_path / "conn.json"), "--out", str(out)]) == 0
    decisions = json.loads(out.read_text())
    assert decisions["tools"]["issue_write.close"]["limited"] is True
    assert "allowed:" in capsys.readouterr().out
