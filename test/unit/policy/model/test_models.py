import pytest
import sentry.models
from pydantic import ValidationError

from aiac.idp.configuration import models as idp_models
from aiac.idp.configuration.models import (
    Role,
    Scope,
    Service,
    ServiceType,
)
from aiac.policy.model.models import (
    PolicyModel,
    PolicyRule,
    RuleEffect,
    ServicePolicyModel,
)

# The core models (Role, RoleKind, Scope, RuleEffect, PolicyRule) and their tests are sentry's
# (s-and-p-team/sentry#14); aiac tests its platform models and that it uses sentry's classes.


def _role(id: str = "role-1", name: str = "admin") -> Role:
    return Role(id=id, name=name, composite=False)


def _scope(id: str = "scope-1", name: str = "read") -> Scope:
    return Scope(id=id, name=name)


# --- One class everywhere: aiac's model modules name sentry's core models ---


def test_aiac_uses_sentrys_core_models():
    assert idp_models.Role is sentry.models.Role
    assert idp_models.RoleKind is sentry.models.RoleKind
    assert idp_models.Scope is sentry.models.Scope
    assert idp_models.AIAC_MANAGED_ATTRIBUTE == sentry.models.AIAC_MANAGED_ATTRIBUTE
    assert PolicyRule is sentry.models.PolicyRule
    assert RuleEffect is sentry.models.RuleEffect


def test_a_service_holds_sentrys_roles_and_scopes():
    service = Service.model_validate(
        {
            "id": "u-1",
            "clientId": "team1/github-tool",
            "enabled": True,
            "roles": [{"id": "r1", "name": "reader", "composite": False}],
            "scopes": [{"id": "s1", "name": "read"}],
        }
    )
    assert type(service.roles[0]) is sentry.models.Role
    assert type(service.scopes[0]) is sentry.models.Scope


# --- ServicePolicyModel (persistent source of truth) ---


def test_service_policy_model_constructs_with_split_rule_lists():
    role = _role()
    scope = _scope()
    allow = PolicyRule(role=role, scope=scope, effect=RuleEffect.ALLOW)
    deny = PolicyRule(role=role, scope=scope, effect=RuleEffect.DENY)
    spm = ServicePolicyModel(
        service_id="github-tool",
        service_type=ServiceType.TOOL,
        owned_roles=[role],
        owned_scopes=[scope],
        inbound_allow_rules=[allow],
        inbound_deny_rules=[deny],
    )
    assert spm.service_id == "github-tool"
    assert spm.service_type == ServiceType.TOOL
    assert spm.owned_roles == [role]
    assert spm.owned_scopes == [scope]
    assert spm.inbound_allow_rules == [allow]
    assert spm.inbound_deny_rules == [deny]


def test_service_policy_model_has_no_intermixed_inbound_rules_field():
    spm = ServicePolicyModel(
        service_id="svc",
        service_type=ServiceType.TOOL,
        owned_roles=[],
        owned_scopes=[],
    )
    # The single intermixed list is gone — allow/deny are explicitly separated.
    assert "inbound_rules" not in ServicePolicyModel.model_fields
    assert not hasattr(spm, "inbound_rules")


def test_service_policy_model_rule_lists_default_empty():
    spm = ServicePolicyModel(
        service_id="svc",
        service_type=ServiceType.TOOL,
        owned_roles=[],
        owned_scopes=[],
    )
    assert spm.inbound_allow_rules == []
    assert spm.inbound_deny_rules == []


def test_service_policy_model_round_trip_string_keys_only():
    role = _role()
    scope = _scope()
    spm = ServicePolicyModel(
        service_id="weather-agent",
        service_type=ServiceType.AGENT,
        owned_roles=[role],
        owned_scopes=[scope],
        inbound_allow_rules=[PolicyRule(role=role, scope=scope, effect=RuleEffect.ALLOW)],
        inbound_deny_rules=[PolicyRule(role=role, scope=scope, effect=RuleEffect.DENY)],
    )
    dumped = spm.model_dump(mode="json")
    assert all(isinstance(k, str) for k in dumped.keys())
    restored = ServicePolicyModel.model_validate(dumped)
    assert restored == spm


def test_service_policy_model_ignores_extra_fields():
    spm = ServicePolicyModel.model_validate(
        {
            "service_id": "svc",
            "service_type": "Tool",
            "owned_roles": [],
            "owned_scopes": [],
            "inbound_allow_rules": [],
            "inbound_deny_rules": [],
            "unknown_field": "ignored",
        }
    )
    assert not hasattr(spm, "unknown_field")


# --- extra='ignore' on the model types ---


def test_policy_model_ignores_extra_fields():
    model = PolicyModel.model_validate({"services": [], "extra_key": "ignored"})
    assert not hasattr(model, "extra_key")


# --- The policy model (D18a) ---


def _spm_body(service_id="team1/github-tool") -> dict:
    return {
        "service_id": service_id,
        "service_type": "Tool",
        "owned_roles": [],
        "owned_scopes": [{"id": "s1", "name": "github-tool.source-read"}],
    }


def test_policy_model_body_parses_to_its_services():
    model = PolicyModel.model_validate({"services": [_spm_body()]})
    assert [spm.service_id for spm in model.services] == ["team1/github-tool"]


def test_policy_model_without_services_is_rejected():
    with pytest.raises(ValidationError):
        PolicyModel.model_validate({})


def test_policy_model_round_trips_through_json():
    model = PolicyModel(services=[ServicePolicyModel.model_validate(_spm_body())])
    dumped = model.model_dump(mode="json")
    assert set(dumped) == {"services"}
    assert PolicyModel.model_validate(dumped) == model
