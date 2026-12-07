"""The realm roles a person can hold, as an identity provider lists them.

``RealmRoles`` is the seam: anything with ``role_names()`` gives the role names a policy may require
of a person (the company-policy split matches its sentences onto them). ``KeycloakRealmRoles`` reads
them from a Keycloak realm with a confidential client's service account (``client_credentials``),
so the caller needs no admin password, only a client whose service account may view the realm's
roles (``view-realm`` of ``realm-management``). Keycloak's own built-in roles (``offline_access``,
``uma_authorization``, ``default-roles-<realm>``) are left out: no person is meant to be granted
anything for holding them.

This is the read-only, client-credentials sibling of ``aiac.idp.configuration.Configuration``,
which goes through aiac's IdP Configuration Service with admin rights. Standard library only.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Any, Protocol, runtime_checkable

from aiac.shared.secrets import Secret

# Keycloak's built-in realm roles, beside ``default-roles-<realm>``.
_BUILT_IN = frozenset({"offline_access", "uma_authorization"})


@runtime_checkable
class RealmRoles(Protocol):
    """A provider of a realm's role names."""

    def role_names(self) -> list[str]:
        """The realm's role names a person can hold, sorted, the provider's built-ins left out."""
        ...


def built_in_roles(realm: str) -> frozenset[str]:
    """Keycloak's built-in roles of ``realm``."""
    return _BUILT_IN | {f"default-roles-{realm}"}


class KeycloakRealmRoles:
    """A Keycloak realm's roles, read with a confidential client's service account."""

    def __init__(self, url: str, realm: str, client_id: str, client_secret: Secret, timeout: float = 10.0) -> None:
        self.url = url.rstrip("/")
        self.realm = realm
        self.client_id = client_id
        self._secret = client_secret
        self.timeout = timeout

    def __repr__(self) -> str:
        return f"KeycloakRealmRoles({self.url!r}, realm={self.realm!r}, client_id={self.client_id!r})"

    def _token(self) -> str:
        body = urllib.parse.urlencode(
            {"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self._secret.value()}
        ).encode()
        realm = urllib.parse.quote(self.realm, safe="")
        url = f"{self.url}/realms/{realm}/protocol/openid-connect/token"
        with urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=self.timeout) as response:
            return json.load(response)["access_token"]

    def _get(self, token: str, path: str) -> Any:
        realm = urllib.parse.quote(self.realm, safe="")
        request = urllib.request.Request(
            f"{self.url}/admin/realms/{realm}{path}", headers={"authorization": f"Bearer {token}"}
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return json.load(response)

    def role_names(self) -> list[str]:
        built_in = built_in_roles(self.realm)
        return sorted(r["name"] for r in self._get(self._token(), "/roles") if r["name"] not in built_in)
