"""The DAM integration's loop: onboarding, then the destinations, then the company step, then the
agent policy step, every poll period.

Each loop lists DAM's Agent resources, onboards each agent with Sentry on whose fingerprint changed
(``onboarding.step``), then keeps dg's destination catalogue current with the hosts of the
Connections those agents hold (``destinations.sync``), then the company policy's rules
(``company.company_step``) against those Connections, then each of those agents' own policy's
rules (``agent_policy.agent_policy_step``). A failure of the destinations or of the company step is
logged (``destinations-unavailable``, ``company-policy-unavailable``) and stops none of the other
steps; the agent policy step isolates each agent's failure (``agent-policy-failed``); any other
failure is logged (``loop-error``) and the next loop tries again. The realm roles are read at most once a loop, shared
by both steps. Each loop's outcome goes to ``Health``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from aiac.idp.realm_roles import RealmRoles

from . import agent_policy, company, destinations, onboarding
from .clients import DamApi, DgApi
from .company import DgCatalogue
from .health import Health
from .log import log
from .org_policy import organisation_policy
from .settings import Settings
from .state import Agents, ConfigMapState, Kube, StateStore


class LoopRoles:
    """The realm roles, read at most once a loop: the first ``role_names()`` asks the provider, the
    rest of the loop gets its answer (or its failure) again."""

    def __init__(self, roles: RealmRoles) -> None:
        self.roles = roles
        self._answer: list[str] | None = None
        self._error: Exception | None = None

    def role_names(self) -> list[str]:
        if self._error is not None:
            raise self._error
        if self._answer is None:
            try:
                self._answer = list(self.roles.role_names())
            except Exception as err:
                self._error = err
                raise
        return list(self._answer)


@dataclass
class Service:
    """The integration's collaborators and its in-memory state."""

    settings: Settings
    kube: Agents
    store: StateStore
    dam: DamApi
    dg: DgApi
    roles: RealmRoles
    catalogue: DgCatalogue
    health: Health
    agents: dict = field(default_factory=dict)
    company: dict = field(default_factory=dict)
    agent_policies: dict = field(default_factory=dict)
    seen: dict = field(default_factory=dict)
    decide_fn: onboarding.DecideFn = onboarding.decide

    @classmethod
    def from_settings(cls, settings: Settings) -> Service:
        kube = Kube(settings.agent_namespace)
        store = ConfigMapState(kube, settings.state_namespace, settings.state_configmap)
        return cls(
            settings=settings, kube=kube, store=store,
            dam=DamApi(settings.dam_url, settings.dam_token),
            dg=DgApi(settings.dg_api_url, settings.dg_api_token),
            roles=settings.realm_roles(),
            catalogue=DgCatalogue(settings.dg_api_url, settings.dg_api_token, settings.dg_rule_schema,
                                  settings.dg_entity_types),
            health=Health(settings.unreachable_loops),
        )

    def load(self) -> None:
        """The state the last run left in the ConfigMap."""
        self.agents = self.store.load_data()
        self.company = self.store.load_company()
        self.agent_policies = self.store.load_agent_policies()

    def policy(self) -> str:
        """The organisation policy the Rules Builder is given, read on each loop."""
        return organisation_policy(self.settings.org_policy, self.settings.org_policy_file)

    def run_once(self) -> bool:
        """One loop. Returns whether it succeeded: the Agent resources were listed and DAM answered
        at least one call with a 2xx. DAM counts as unreachable for the loop when a call to it got no
        answer and none got one. Records the outcome in ``health``."""
        self.dam.reset_counts()
        listed = False
        try:
            enforcing = onboarding.step(self.kube, self.store, self.dam, self.agents, self.policy(),
                                        decide_fn=self.decide_fn, seen=self.seen,
                                        retry_seconds=self.settings.retry_seconds)
            listed = True
            roles = LoopRoles(self.roles)
            try:
                destinations.sync(self.dg, enforcing, self.seen,
                                  destinations.DestinationTypes.parse(self.settings.destination_types))
            except Exception as err:  # noqa: BLE001 - dg unreachable or refusing: retried next loop
                log("destinations-unavailable", error=type(err).__name__, detail=str(err)[:300])
            try:
                connections = [c for agent_id in sorted(self.seen) for c in self.seen[agent_id]]
                self.company = company.company_step(self.store, roles, self.catalogue, self.company,
                                                    connections, enforcing, self.dam, self.dg,
                                                    retry_seconds=self.settings.retry_seconds)
            except Exception as err:  # noqa: BLE001 - DAM, the IdP, dg or the data check: retried next loop
                log("company-policy-unavailable", error=type(err).__name__, detail=str(err)[:300])
            try:
                agent_policy.agent_policy_step(self.store, roles, self.catalogue, self.agent_policies, enforcing,
                                               self.seen, self.dam, self.dg,
                                               retry_seconds=self.settings.retry_seconds)
            except Exception as err:  # noqa: BLE001 - the state store: retried next loop
                log("agent-policies-unavailable", error=type(err).__name__, detail=str(err)[:300])
        except Exception as err:  # noqa: BLE001 - keep watching; the next loop retries
            log("loop-error", error=type(err).__name__, detail=str(err)[:300])
        unreachable = self.dam.unreachable > 0 and self.dam.answered == 0
        succeeded = listed and self.dam.succeeded > 0
        self.health.record(succeeded=succeeded, dam_unreachable=unreachable)
        return succeeded

    def run_forever(self) -> None:
        while True:
            self.run_once()
            time.sleep(self.settings.poll_seconds)
