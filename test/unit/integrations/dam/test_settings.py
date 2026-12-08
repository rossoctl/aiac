"""The DAM integration's settings, from the environment: defaults, secrets from files, problems."""

from __future__ import annotations

from aiac.integrations.dam.settings import Settings
from test.unit.integrations.dam.helpers import ENV, set_env

NAMES = list(ENV) + [
    "AIAC_DAM_TOKEN_FILE", "AIAC_DAM_DATA_CHECK_URL", "AIAC_DAM_DATA_CHECK_TOKEN_FILE", "AIAC_DAM_AGENT_NAMESPACE",
    "AIAC_DAM_STATE_NAMESPACE", "AIAC_DAM_STATE_CONFIGMAP", "AIAC_DAM_POLL_SECONDS", "AIAC_DAM_RETRY_SECONDS",
    "AIAC_DAM_HEALTH_HOST", "AIAC_DAM_HEALTH_PORT", "AIAC_DAM_UNREACHABLE_LOOPS", "AIAC_ORG_POLICY",
    "AIAC_ORG_POLICY_FILE", "KEYCLOAK_REALM", "KEYCLOAK_CLIENT_ID", "KEYCLOAK_CLIENT_SECRET_FILE", "DG_API_URL",
    "DG_API_TOKEN", "DG_API_TOKEN_FILE", "DG_RULE_SCHEMA", "DG_ENTITY_TYPES", "AIAC_DAM_DESTINATION_TYPES",
]


def clear(monkeypatch) -> None:
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)


def test_the_defaults(monkeypatch, tmp_path):
    clear(monkeypatch)
    s = Settings.from_env(sa_namespace=tmp_path / "none")
    assert (s.agent_namespace, s.state_namespace, s.state_configmap) == (
        "platform-agents", "sentry-dam", "mcp-policy-data")
    assert s.destination_types == ""
    assert (s.poll_seconds, s.retry_seconds, s.health_host, s.health_port, s.unreachable_loops) == (
        5.0, 60.0, "0.0.0.0", 8080, 3)
    assert (s.org_policy, s.org_policy_file) == ("", "")
    assert (s.keycloak_realm, s.keycloak_client_id) == ("platform", "sentry-policy")
    assert s.dg_api_url == "http://data-governance-ui.data-governance:8080" and not s.dg_api_token.is_set
    # dg's rule vocabulary: its schema and entity list, from dg's API unless a path or a URL is given.
    assert (s.dg_rule_schema, s.dg_entity_types) == (
        "http://data-governance-ui.data-governance:8080/risk/rules/schema",
        "http://data-governance-ui.data-governance:8080/risk/rules/entity-types")
    assert s.problems() == [
        "AIAC_DAM_API_URL is not set", "AIAC_DAM_TOKEN_FILE or AIAC_DAM_TOKEN is not set",
        "KEYCLOAK_URL is not set",
        "KEYCLOAK_CLIENT_SECRET_FILE or KEYCLOAK_CLIENT_SECRET is not set", "LLM_BASE_URL is not set",
        "LLM_MODEL is not set", "LLM_API_KEY is not set"]


def test_the_state_namespace_defaults_to_the_pods_own(monkeypatch, tmp_path):
    clear(monkeypatch)
    ns = tmp_path / "namespace"
    ns.write_text("sentry-prod\n")
    assert Settings.from_env(sa_namespace=ns).state_namespace == "sentry-prod"
    monkeypatch.setenv("AIAC_DAM_STATE_NAMESPACE", "elsewhere")
    assert Settings.from_env(sa_namespace=ns).state_namespace == "elsewhere"


def test_values_secret_files_and_bad_numbers(monkeypatch, tmp_path):
    clear(monkeypatch)
    token = tmp_path / "dam-token"
    token.write_text("file-token-81bd\n")
    set_env(monkeypatch, AIAC_DAM_TOKEN_FILE=str(token), AIAC_DAM_POLL_SECONDS="abc",
            AIAC_DAM_RETRY_SECONDS="5", AIAC_DAM_HEALTH_PORT="9090", AIAC_DAM_UNREACHABLE_LOOPS="0",
            AIAC_DAM_API_URL="http://dam:4003/", DG_API_URL="http://dg:8080/")
    s = Settings.from_env(sa_namespace=tmp_path / "none")
    assert s.problems() == []
    assert s.dam_url == "http://dam:4003" and s.dg_api_url == "http://dg:8080"
    assert s.dg_rule_schema == "http://dg:8080/risk/rules/schema"
    set_env(monkeypatch, DG_RULE_SCHEMA="/etc/dg/policy.schema.json", DG_ENTITY_TYPES="https://dg.example/e.csv")
    assert (Settings.from_env(sa_namespace=tmp_path / "none").dg_rule_schema,
            Settings.from_env(sa_namespace=tmp_path / "none").dg_entity_types) == (
        "/etc/dg/policy.schema.json", "https://dg.example/e.csv")
    assert s.dam_token.value() == "file-token-81bd", "the file wins over AIAC_DAM_TOKEN"
    assert (s.poll_seconds, s.retry_seconds, s.health_port, s.unreachable_loops) == (5.0, 5.0, 9090, 3)


def test_no_secret_shows_in_the_summary_or_the_repr(monkeypatch, tmp_path):
    clear(monkeypatch)
    set_env(monkeypatch, DG_API_TOKEN="dg-token-4411")
    s = Settings.from_env(sa_namespace=tmp_path / "none")
    shown = repr(s) + repr(s.summary()) + repr(s.realm_roles())
    for secret in (ENV["AIAC_DAM_TOKEN"], ENV["KEYCLOAK_CLIENT_SECRET"],
                   ENV["LLM_API_KEY"], "dg-token-4411"):
        assert secret not in shown
    assert s.summary()["dam_token"] == "env AIAC_DAM_TOKEN"


def test_the_realm_roles_come_from_the_idp_layer(monkeypatch, tmp_path):
    from aiac.idp.realm_roles import KeycloakRealmRoles, RealmRoles

    clear(monkeypatch)
    set_env(monkeypatch, KEYCLOAK_REALM="dam", KEYCLOAK_CLIENT_ID="sentry")
    roles = Settings.from_env(sa_namespace=tmp_path / "none").realm_roles()
    assert isinstance(roles, KeycloakRealmRoles) and isinstance(roles, RealmRoles)
    assert (roles.url, roles.realm, roles.client_id) == ("http://keycloak.invalid", "dam", "sentry")


def test_the_destination_types_are_checked(monkeypatch, tmp_path):
    clear(monkeypatch)
    set_env(monkeypatch, AIAC_DAM_DESTINATION_TYPES='{"templates": {"github-app": "github"}}')
    assert Settings.from_env(sa_namespace=tmp_path / "none").problems() == []
    set_env(monkeypatch, AIAC_DAM_DESTINATION_TYPES='{"hosts": ["github.com"]}')
    (problem,) = Settings.from_env(sa_namespace=tmp_path / "none").problems()
    assert problem.startswith("AIAC_DAM_DESTINATION_TYPES is not valid")
