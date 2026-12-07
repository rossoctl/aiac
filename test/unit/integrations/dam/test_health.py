"""The DAM integration's health: ready after the first successful loop, not ready once DAM has been
unreachable for N loops running; served on /healthz and /readyz."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request

import pytest

from aiac.integrations.dam.health import Health, serve
from test.unit.integrations.dam.fakes import FakeKube, cr, github
from test.unit.integrations.dam.helpers import service


def get(url: str) -> tuple[int, dict]:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


@pytest.fixture
def served():
    health = Health(unreachable_limit=2)
    server = serve(health, "127.0.0.1", 0)
    yield health, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_the_endpoint_answers_liveness_and_readiness(served):
    health, url = served
    assert get(url + "/healthz") == (200, {"ok": True})
    status, body = get(url + "/readyz")
    assert status == 503 and body["ready"] is False and body["reason"] == "no loop has succeeded yet"

    health.record(succeeded=True, dam_unreachable=False)
    status, body = get(url + "/readyz")
    assert status == 200 and body["ready"] is True and body["loops"] == 1

    health.record(succeeded=False, dam_unreachable=True)
    assert get(url + "/readyz")[0] == 200, "one unreachable loop is below the limit"
    health.record(succeeded=False, dam_unreachable=True)
    status, body = get(url + "/readyz")
    assert status == 503 and body["reason"] == "DAM unreachable for 2 loops"
    assert get(url + "/healthz")[0] == 200, "liveness does not depend on DAM"

    health.record(succeeded=True, dam_unreachable=False)
    assert get(url + "/readyz")[0] == 200
    assert get(url + "/nothing")[0] == 404


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_the_loop_reports_its_outcome(monkeypatch, dam, data_check):
    dam.connections["agent-w"] = [github(tools=["issue_read"])]
    svc = service(monkeypatch, dam, data_check, FakeKube([cr("agent-w", sentry=True)]))
    assert not svc.health.readiness()[0]
    assert svc.run_once() is True
    assert svc.health.readiness()[0]


def test_an_unreachable_dam_fails_readiness_after_n_loops(monkeypatch, dam, data_check):
    svc = service(monkeypatch, dam, data_check, FakeKube([cr("agent-w", sentry=True)]), unreachable_loops=2,
                  dam_url=f"http://127.0.0.1:{_closed_port()}")
    assert svc.run_once() is False
    assert svc.health.readiness()[1]["reason"] == "no loop has succeeded yet"
    good = svc.dam.base_url
    svc.dam.base_url = dam.url
    assert svc.run_once() is True and svc.health.readiness()[0]
    svc.dam.base_url = good
    svc.run_once()
    assert svc.health.readiness()[0]
    svc.run_once()
    ready, body = svc.health.readiness()
    assert not ready and body["unreachable_loops"] == 2


def test_a_dam_that_refuses_is_reachable_but_not_a_success(monkeypatch, dam, data_check):
    svc = service(monkeypatch, dam, data_check, FakeKube([]))
    svc.dam._token = type(svc.dam._token)(env="x", _literal="wrong-token")
    assert svc.run_once() is False
    assert svc.health.unreachable_running == 0
