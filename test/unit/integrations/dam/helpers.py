"""A Service wired to the fakes, for the loop, health and organisation-policy tests."""

from __future__ import annotations

from aiac.agent import company_policy
from aiac.integrations.dam.clients import DamApi, DataCheckApi
from aiac.integrations.dam.health import Health
from aiac.integrations.dam.service import Service
from aiac.integrations.dam.settings import Settings
from test.unit.integrations.dam.fakes import (
    DATA_RULES_TOKEN,
    TOKEN,
    FakeCatalogue,
    FakeDam,
    FakeDataCheck,
    FakeKube,
    FakeRealmRoles,
)

ENV = {
    "AIAC_DAM_API_URL": "http://dam.invalid",
    "AIAC_DAM_TOKEN": TOKEN,
    "AIAC_DAM_DATA_CHECK_TOKEN": DATA_RULES_TOKEN,
    "KEYCLOAK_URL": "http://keycloak.invalid",
    "KEYCLOAK_CLIENT_SECRET": "test-kc-secret-0c4e",
    "LLM_BASE_URL": "http://llm.invalid/v1",
    "LLM_MODEL": "test-model",
    "LLM_API_KEY": "test-llm-key-77aa",
}


def set_env(monkeypatch, **more: str) -> None:
    for name in list(ENV) + [k for k in more]:
        monkeypatch.delenv(name, raising=False)
    for name, value in {**ENV, **more}.items():
        monkeypatch.setenv(name, value)


def service(monkeypatch, dam: FakeDam, data_check: FakeDataCheck, kube: FakeKube, unreachable_loops: int = 3,
            dam_url: str | None = None, **env: str) -> Service:
    """A Service on the fakes, with the settings read from the environment and the split stubbed
    (it records each text it is given in ``service.splits``)."""
    set_env(monkeypatch, AIAC_DAM_UNREACHABLE_LOOPS=str(unreachable_loops), **env)
    splits: list[str] = []
    monkeypatch.setattr(company_policy, "split", lambda text, *a, **k: splits.append(text) or company_policy.Split())
    settings = Settings.from_env()
    svc = Service(settings=settings, kube=kube, store=kube, dam=DamApi(dam_url or dam.url, TOKEN),
                  data_check=DataCheckApi(data_check.url, DATA_RULES_TOKEN), roles=FakeRealmRoles(),
                  catalogue=FakeCatalogue(), health=Health(settings.unreachable_loops))
    svc.splits = splits  # type: ignore[attr-defined]
    return svc
