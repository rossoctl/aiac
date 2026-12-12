from enum import Enum
from typing import Any, NewType

from pydantic import BaseModel, ConfigDict, model_validator

# The core models are sentry's (s-and-p-team/sentry#14): one ``Role``, ``RoleKind`` and ``Scope``
# class everywhere, and the ``aiac.managed`` marker with them. aiac keeps its platform models
# (``Subject``, ``Service``, ``ServiceType``) and the Keycloak/SPIFFE fields below.
from sentry.models import AIAC_MANAGED_ATTRIBUTE, Role, RoleKind, Scope

__all__ = [
    "AIAC_MANAGED_ATTRIBUTE",
    "SERVICE_TYPE_ATTRIBUTE",
    "ClientId",
    "Role",
    "RoleKind",
    "Scope",
    "Service",
    "ServiceType",
    "ServiceUuid",
    "Subject",
]


class ServiceType(str, Enum):
    """Canonical service-type vocabulary, shared by the IdP library, the IdP service, and the
    AIAC agent sub-agents. Values are capitalized (``Agent``/``Tool``) to match the Keycloak
    ``client.type`` attribute; as a ``str`` enum, ``ServiceType.AGENT == "Agent"`` holds, so it
    is a drop-in for the former ``Literal["Agent", "Tool"]``. The operator's ``rossoctl.io/type``
    pod label is lowercase (``agent``/``tool``) and is normalized to a member via
    ``ServiceType(label.capitalize())`` at classification time."""

    AGENT = "Agent"
    TOOL = "Tool"


# Keycloak attribute that carries a service's (client's) type. AIAC calls the concept
# "service type" everywhere (``Service.type`` ∈ {``Agent``,``Tool``}); the underlying Keycloak
# client attribute is named ``client.type``. The value is a plain string (``"Agent"``/``"Tool"``,
# capitalized to match ``ServiceType``) — a list value fails resolution → type ``None``.
SERVICE_TYPE_ATTRIBUTE = "client.type"


class Subject(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    username: str
    email: str | None = None
    firstName: str | None = None
    lastName: str | None = None
    enabled: bool
    roles: list["Role"] = []


# The two ids Keycloak gives every client. They cannot merge: after an offboard the client is gone, so
# UUID→clientId resolution is impossible. The UUID is only for finding the service in the IdP;
# inside the PCE every service id is the clientId.
ServiceUuid = NewType("ServiceUuid", str)
"""``Service.id`` — the Keycloak internal client UUID (slash-free). Carried by ``CLIENT_CREATED``,
``/apply/service/{uuid}``, UC1 Provision and the PRB."""

ClientId = NewType("ClientId", str)
"""``Service.serviceId`` — the Keycloak ``clientId`` (a SPIFFE ID, can contain ``/``). The SPM key,
``PolicyRule.scope.serviceId`` and the ``decommission`` key."""


class Service(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    serviceId: str
    name: str | None = None
    description: str | None = None
    enabled: bool
    type: ServiceType | None = None
    roles: list["Role"] = []
    scopes: list["Scope"] = []

    @model_validator(mode="before")
    @classmethod
    def _resolve_keycloak_fields(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        updates: dict[str, Any] = {}

        # Keycloak uses clientId as the identifier; name is a display name
        # that is often a localisation placeholder like ${client_account}.
        client_id = data.get("clientId")
        name = data.get("name")
        if client_id and (not name or str(name).startswith("${")):
            updates["name"] = client_id

        # Surface Keycloak's human-readable clientId as serviceId (id stays the UUID).
        if client_id and not data.get("serviceId"):
            updates["serviceId"] = client_id

        # Resolve service type. Precedence: explicit ``type`` (already set, skipped here) →
        # Keycloak ``client.type`` attribute (plain string ∈ {Agent,Tool}) → None. A
        # list-valued or unrecognized attribute fails the string check → None. clientId
        # shape (e.g. ``spiffe://``) is not consulted: it signals SPIRE-enablement, not
        # agent-vs-tool — the operator's ``rossoctl.io/type`` label (persisted as
        # ``client.type``) is the authoritative type signal.
        if data.get("type") is None:
            attrs = data.get("attributes") or {}
            stored_type = attrs.get(SERVICE_TYPE_ATTRIBUTE)
            if stored_type in ("Agent", "Tool"):
                updates["type"] = stored_type

        return {**data, **updates} if updates else data


Subject.model_rebuild()
Service.model_rebuild()
