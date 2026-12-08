"""The DAM integration's settings: one object, read from the environment, with defaults.

DAM and the data check:

- ``AIAC_DAM_API_URL``: DAM's internal Sentry API (tool rules, company policy, company rules,
  agent policies and their rules). Required.
- ``AIAC_DAM_TOKEN_FILE`` / ``AIAC_DAM_TOKEN``: the bearer DAM's internal Sentry API takes. Required.
- ``DG_API_URL``: data governance's API (dg), which takes the data rules of each policy version
  (``PUT /risk/rules/written/...``) and the destination catalogue's entries of DAM's Connections
  (``PUT /risk/destinations/dam``), and whose rule catalogue (``GET /risk/rules``) the split reads.
  Default ``http://data-governance-ui.data-governance:8080``.
- ``AIAC_DAM_DESTINATION_TYPES``: what type of destination each Connection's host is, for dg's
  destination catalogue: ``{"templates": {<Template id>: <type>}, "hosts": {<domain>: <type>}}``
  (``destinations.DestinationTypes``). Empty: every host is of no known type.
- ``DG_API_TOKEN_FILE`` / ``DG_API_TOKEN``: the bearer dg's API takes, when it takes one. Unset.
- ``DG_RULE_SCHEMA``: dg's rule schema (``policy.schema.json``), whose fields and enums the data
  rules are written in: a path or an ``http(s)://`` URL. Default ``<DG_API_URL>/risk/rules/schema``.
- ``DG_ENTITY_TYPES``: dg's entity list (``EntityTypesForTokenClassification_with_tags.csv``), the
  entity types the data rules name: a path or an ``http(s)://`` URL. Default
  ``<DG_API_URL>/risk/rules/entity-types``. A URL is read with ``DG_API_TOKEN`` when it is set.

Kubernetes:

- ``AIAC_DAM_AGENT_NAMESPACE``: the namespace of DAM's Agent resources. Default ``platform-agents``.
- ``AIAC_DAM_STATE_NAMESPACE``: the namespace of the state ConfigMap. Default the pod's own
  namespace (its ServiceAccount's), else ``sentry-dam``.
- ``AIAC_DAM_STATE_CONFIGMAP``: the ConfigMap that keeps the decisions and the last split.
  Default ``mcp-policy-data``.

The loop and its health:

- ``AIAC_DAM_POLL_SECONDS``: the pause between two loops. Default ``5``.
- ``AIAC_DAM_RETRY_SECONDS``: how long a failed onboarding, or a failed agent policy split, waits
  before it is tried again.
  Default ``60``.
- ``AIAC_DAM_HEALTH_HOST``: the address the health endpoint listens on. Default ``0.0.0.0``.
- ``AIAC_DAM_HEALTH_PORT``: the port of ``/healthz`` and ``/readyz``; ``0`` turns the endpoint off.
  Default ``8080``.
- ``AIAC_DAM_UNREACHABLE_LOOPS``: ``/readyz`` fails once DAM was unreachable this many loops
  running. Default ``3``.

The organisation policy (``org_policy``):

- ``AIAC_ORG_POLICY``: more organisation policy text for the Rules Builder, after the built-in
  description policy. Empty.
- ``AIAC_ORG_POLICY_FILE``: a mounted file with more organisation policy text, after
  ``AIAC_ORG_POLICY``, read on each loop. Unset.

The realm roles (aiac's idp layer, ``aiac.idp.realm_roles``):

- ``KEYCLOAK_URL``: the Keycloak the realm roles are read from. Required.
- ``KEYCLOAK_REALM``: the realm. Default ``platform`` (DAM's).
- ``KEYCLOAK_CLIENT_ID``: the confidential client whose service account reads the roles.
  Default ``sentry-policy``.
- ``KEYCLOAK_CLIENT_SECRET_FILE`` / ``KEYCLOAK_CLIENT_SECRET``: that client's secret. Required.

The LLM, as aiac reads it (``aiac.agent.llm.load_llm_settings``): ``LLM_BASE_URL``, ``LLM_MODEL``
and ``LLM_API_KEY`` are required; ``LLM_REQUEST_TIMEOUT``, ``LLM_MAX_RETRIES``,
``LLM_RETRY_BACKOFF_MIN`` and ``LLM_RETRY_BACKOFF_MAX`` keep aiac's defaults. ``LOG_LEVEL``
(default ``INFO``) sets the log level.

A ``*_FILE`` variable names a mounted Secret file and wins over the variable without the suffix;
the file is read again on every use. A bad number falls back to its default. No secret is ever
logged: ``problems()`` and ``summary()`` name only where each comes from.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from aiac.agent.llm import LLMSettings, load_llm_settings
from aiac.idp.realm_roles import KeycloakRealmRoles
from aiac.shared.env import env_num
from aiac.shared.secrets import Secret, secret_from_env

from .destinations import DestinationTypes

_SA_NAMESPACE = Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace")


def _own_namespace(path: Path = _SA_NAMESPACE) -> str:
    try:
        return path.read_text().strip() or "sentry-dam"
    except OSError:
        return "sentry-dam"


def _env(name: str, default: str) -> str:
    return (os.environ.get(name) or "").strip() or default


@dataclass(frozen=True)
class Settings:
    """Everything the DAM integration is configured by. ``from_env()`` reads it."""

    dam_url: str
    dam_token: Secret
    agent_namespace: str
    state_namespace: str
    state_configmap: str
    poll_seconds: float
    retry_seconds: float
    dg_api_url: str
    dg_api_token: Secret
    dg_rule_schema: str
    dg_entity_types: str
    destination_types: str
    health_host: str
    health_port: int
    unreachable_loops: int
    org_policy: str
    org_policy_file: str
    keycloak_url: str
    keycloak_realm: str
    keycloak_client_id: str
    keycloak_client_secret: Secret
    llm: LLMSettings = field(repr=False)  # its repr carries the API key

    @classmethod
    def from_env(cls, sa_namespace: Path = _SA_NAMESPACE) -> Settings:
        dg_api_url = _env("DG_API_URL", "http://data-governance-ui.data-governance:8080").rstrip("/")
        return cls(
            dam_url=_env("AIAC_DAM_API_URL", "").rstrip("/"),
            dam_token=secret_from_env("AIAC_DAM_TOKEN"),
            agent_namespace=_env("AIAC_DAM_AGENT_NAMESPACE", "platform-agents"),
            state_namespace=_env("AIAC_DAM_STATE_NAMESPACE", "") or _own_namespace(sa_namespace),
            state_configmap=_env("AIAC_DAM_STATE_CONFIGMAP", "mcp-policy-data"),
            poll_seconds=env_num("AIAC_DAM_POLL_SECONDS", 5.0, float, minimum=0.0, exclusive=True),
            retry_seconds=env_num("AIAC_DAM_RETRY_SECONDS", 60.0, float, minimum=0.0),
            dg_api_url=dg_api_url,
            dg_api_token=secret_from_env("DG_API_TOKEN"),
            dg_rule_schema=_env("DG_RULE_SCHEMA", f"{dg_api_url}/risk/rules/schema"),
            dg_entity_types=_env("DG_ENTITY_TYPES", f"{dg_api_url}/risk/rules/entity-types"),
            destination_types=os.environ.get("AIAC_DAM_DESTINATION_TYPES", "").strip(),
            health_host=_env("AIAC_DAM_HEALTH_HOST", "0.0.0.0"),
            health_port=env_num("AIAC_DAM_HEALTH_PORT", 8080, int, minimum=0),
            unreachable_loops=env_num("AIAC_DAM_UNREACHABLE_LOOPS", 3, int, minimum=1),
            org_policy=os.environ.get("AIAC_ORG_POLICY", "").strip(),
            org_policy_file=_env("AIAC_ORG_POLICY_FILE", ""),
            keycloak_url=_env("KEYCLOAK_URL", "").rstrip("/"),
            keycloak_realm=_env("KEYCLOAK_REALM", "platform"),
            keycloak_client_id=_env("KEYCLOAK_CLIENT_ID", "sentry-policy"),
            keycloak_client_secret=secret_from_env("KEYCLOAK_CLIENT_SECRET"),
            llm=load_llm_settings(),
        )

    def problems(self) -> list[str]:
        """What keeps the integration from running, by the env names to set. Empty when none."""
        out = []
        if not self.dam_url:
            out.append("AIAC_DAM_API_URL is not set")
        if not self.dam_token.is_set:
            out.append("AIAC_DAM_TOKEN_FILE or AIAC_DAM_TOKEN is not set")
        if not self.keycloak_url:
            out.append("KEYCLOAK_URL is not set")
        if not self.keycloak_client_secret.is_set:
            out.append("KEYCLOAK_CLIENT_SECRET_FILE or KEYCLOAK_CLIENT_SECRET is not set")
        try:
            DestinationTypes.parse(self.destination_types)
        except ValueError as err:
            out.append(f"AIAC_DAM_DESTINATION_TYPES is not valid: {err}")
        if not self.llm.base_url:
            out.append("LLM_BASE_URL is not set")
        if not self.llm.model:
            out.append("LLM_MODEL is not set")
        if not self.llm.api_key:
            out.append("LLM_API_KEY is not set")
        return out

    def summary(self) -> dict:
        """The settings as the start log shows them: no secret, only where each comes from."""
        return {
            "dam_url": self.dam_url, "dam_token": self.dam_token.source,
            "agent_namespace": self.agent_namespace, "state": f"{self.state_namespace}/{self.state_configmap}",
            "poll_seconds": self.poll_seconds, "retry_seconds": self.retry_seconds,
            "dg_api_url": self.dg_api_url, "dg_api_token": self.dg_api_token.source,
            "dg_rule_schema": self.dg_rule_schema, "dg_entity_types": self.dg_entity_types,
            "destination_types": self.destination_types or None,
            "health": f"{self.health_host}:{self.health_port}",
            "unreachable_loops": self.unreachable_loops, "org_policy_chars": len(self.org_policy),
            "org_policy_file": self.org_policy_file or None, "keycloak_url": self.keycloak_url,
            "keycloak_realm": self.keycloak_realm, "keycloak_client_id": self.keycloak_client_id,
            "keycloak_client_secret": self.keycloak_client_secret.source,
            "llm_base_url": self.llm.base_url, "llm_model": self.llm.model,
        }

    def realm_roles(self) -> KeycloakRealmRoles:
        """The realm roles provider these settings name (aiac's idp layer)."""
        return KeycloakRealmRoles(self.keycloak_url, self.keycloak_realm, self.keycloak_client_id,
                                  self.keycloak_client_secret)
