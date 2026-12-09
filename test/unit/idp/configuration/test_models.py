from aiac.idp.configuration.models import Service, Subject


class TestSubject:
    def test_full_payload(self):
        s = Subject.model_validate(
            {
                "id": "u1",
                "username": "alice",
                "email": "alice@example.com",
                "firstName": "Alice",
                "lastName": "Smith",
                "enabled": True,
            }
        )
        assert s.id == "u1"
        assert s.username == "alice"
        assert s.email == "alice@example.com"
        assert s.firstName == "Alice"
        assert s.lastName == "Smith"
        assert s.enabled is True

    def test_optional_fields_absent(self):
        s = Subject.model_validate({"id": "u2", "username": "bob", "enabled": False})
        assert s.email is None
        assert s.firstName is None
        assert s.lastName is None

    def test_roles_populated(self):
        s = Subject.model_validate(
            {
                "id": "u1",
                "username": "alice",
                "enabled": True,
                "roles": [{"id": "r1", "name": "admin", "composite": False}],
            }
        )
        assert len(s.roles) == 1
        assert s.roles[0].name == "admin"

    def test_roles_default_empty(self):
        s = Subject.model_validate({"id": "u1", "username": "alice", "enabled": True})
        assert s.roles == []

    def test_extra_fields_ignored(self):
        s = Subject.model_validate({"id": "u3", "username": "carol", "enabled": True, "unknownField": "garbage"})
        assert not hasattr(s, "unknownField")


class TestService:
    def test_full_payload(self):
        s = Service.model_validate(
            {
                "id": "c1",
                "clientId": "c1",
                "name": "My Application",
                "description": "Does things",
                "enabled": True,
                "type": "Agent",
            }
        )
        assert s.id == "c1"
        assert s.name == "My Application"
        assert s.description == "Does things"
        assert s.enabled is True
        assert s.type == "Agent"

    def test_type_tool(self):
        s = Service.model_validate({"id": "c1", "clientId": "c1", "name": "tool-svc", "enabled": True, "type": "Tool"})
        assert s.type == "Tool"

    def test_type_none_when_absent(self):
        s = Service.model_validate({"id": "c2", "clientId": "c2", "name": "bare", "enabled": True})
        assert s.type is None

    def test_optional_fields_absent(self):
        s = Service.model_validate({"id": "c2", "serviceId": "c2", "enabled": False})
        assert s.name is None
        assert s.description is None
        assert s.type is None

    def test_description_present(self):
        s = Service.model_validate({"id": "c1", "clientId": "c1", "enabled": True, "description": "a desc"})
        assert s.description == "a desc"

    def test_description_absent_is_none(self):
        s = Service.model_validate({"id": "c1", "clientId": "c1", "enabled": True})
        assert s.description is None

    def test_roles_populated(self):
        s = Service.model_validate(
            {
                "id": "c1",
                "clientId": "c1",
                "enabled": True,
                "roles": [{"id": "r1", "name": "admin", "composite": False}],
            }
        )
        assert len(s.roles) == 1
        assert s.roles[0].name == "admin"

    def test_roles_default_empty(self):
        s = Service.model_validate({"id": "c1", "clientId": "c1", "enabled": True})
        assert s.roles == []

    def test_scopes_populated(self):
        s = Service.model_validate(
            {
                "id": "c1",
                "clientId": "c1",
                "enabled": True,
                "scopes": [{"id": "s1", "name": "email"}],
            }
        )
        assert len(s.scopes) == 1
        assert s.scopes[0].name == "email"

    def test_scopes_default_empty(self):
        s = Service.model_validate({"id": "c1", "clientId": "c1", "enabled": True})
        assert s.scopes == []

    def test_serviceId_populated_from_clientId(self):
        s = Service.model_validate({"id": "c1", "enabled": True, "clientId": "my-app"})
        assert s.serviceId == "my-app"

    def test_serviceId_provided_directly_when_clientId_absent(self):
        s = Service.model_validate({"id": "c1", "enabled": True, "serviceId": "explicit-svc"})
        assert s.serviceId == "explicit-svc"

    def test_no_clientId_field(self):
        s = Service.model_validate({"id": "c1", "enabled": True, "clientId": "my-app"})
        assert not hasattr(s, "clientId")
        assert s.serviceId == "my-app"

    def test_no_protocol_field(self):
        s = Service.model_validate({"id": "c1", "clientId": "c1", "enabled": True, "protocol": "openid-connect"})
        assert not hasattr(s, "protocol")

    def test_no_publicClient_field(self):
        s = Service.model_validate({"id": "c1", "clientId": "c1", "enabled": True, "publicClient": False})
        assert not hasattr(s, "publicClient")

    def test_extra_fields_ignored(self):
        s = Service.model_validate({"id": "c3", "clientId": "c3", "enabled": True, "surplusField": "ignored"})
        assert not hasattr(s, "surplusField")


class TestServiceNameResolution:
    def test_placeholder_name_replaced_by_clientId(self):
        s = Service.model_validate(
            {
                "id": "abc123",
                "clientId": "account",
                "name": "${client_account}",
                "enabled": True,
            }
        )
        assert s.name == "account"

    def test_absent_name_resolved_from_clientId(self):
        s = Service.model_validate(
            {
                "id": "abc456",
                "clientId": "mlflow",
                "enabled": True,
            }
        )
        assert s.name == "mlflow"

    def test_valid_display_name_not_replaced_by_clientId(self):
        s = Service.model_validate(
            {
                "id": "abc789",
                "clientId": "github-tool",
                "name": "GitHub Tool",
                "enabled": True,
            }
        )
        assert s.name == "GitHub Tool"


class TestServiceTypeResolution:
    def test_type_agent_from_client_type_attribute(self):
        s = Service.model_validate(
            {
                "id": "c1",
                "clientId": "some-agent",
                "enabled": True,
                "attributes": {"client.type": "Agent"},
            }
        )
        assert s.type == "Agent"

    def test_type_tool_from_client_type_attribute(self):
        s = Service.model_validate(
            {
                "id": "c2",
                "clientId": "github-tool",
                "enabled": True,
                "attributes": {"client.type": "Tool"},
            }
        )
        assert s.type == "Tool"

    def test_type_none_from_spiffe_clientId_without_attribute(self):
        # A spiffe:// clientId means the workload is SPIRE-enabled, not that it is an
        # agent. Without a client.type attribute the type stays None regardless of
        # clientId shape; the operator's rossoctl.io/type label (persisted as client.type)
        # is the authoritative agent/tool signal.
        s = Service.model_validate(
            {
                "id": "c3",
                "clientId": "spiffe://cluster.local/ns/team1/sa/git-issue-agent",
                "enabled": True,
            }
        )
        assert s.type is None

    def test_type_none_when_no_attribute_and_non_spiffe_clientId(self):
        s = Service.model_validate(
            {
                "id": "c3b",
                "clientId": "mlflow",
                "enabled": True,
                "attributes": {},
            }
        )
        assert s.type is None

    def test_explicit_type_not_overridden_by_validator(self):
        s = Service.model_validate(
            {
                "id": "c4",
                "clientId": "spiffe://cluster.local/ns/team1/sa/some-agent",
                "enabled": True,
                "type": "Tool",
            }
        )
        assert s.type == "Tool"

    def test_unknown_client_type_attribute_value_gives_none(self):
        s = Service.model_validate(
            {
                "id": "c5",
                "clientId": "mlflow",
                "enabled": True,
                "attributes": {"client.type": "Unknown"},
            }
        )
        assert s.type is None

    def test_list_valued_client_type_attribute_gives_none(self):
        # Plain-string invariant: client attributes are plain strings. A list value
        # (as realm-role attributes use) fails the ``in ("Agent","Tool")`` check → type None.
        # Regression guard for the silent empty-pipeline-output failure mode.
        s = Service.model_validate(
            {
                "id": "c6",
                "clientId": "mlflow",
                "enabled": True,
                "attributes": {"client.type": ["Agent"]},
            }
        )
        assert s.type is None


class TestKeycloakRealWorldPayloads:
    """Each model parsed against a realistic Keycloak API payload including extra noise fields."""

    def test_subject_keycloak_user(self):
        s = Subject.model_validate(
            {
                "id": "d4e5f6a7-b8c9-0d1e-2f3a-4b5c6d7e8f90",
                "username": "alice",
                "email": "alice@rossoctl.org",
                "firstName": "Alice",
                "lastName": "Rossoctl",
                "enabled": True,
                "emailVerified": True,
                "createdTimestamp": 1700000000,
                "roles": [
                    {
                        "id": "r-admin-uuid",
                        "name": "rossoctl-admin",
                        "composite": False,
                        "clientRole": False,
                    }
                ],
            }
        )
        assert s.id == "d4e5f6a7-b8c9-0d1e-2f3a-4b5c6d7e8f90"
        assert s.username == "alice"
        assert s.email == "alice@rossoctl.org"
        assert s.firstName == "Alice"
        assert s.lastName == "Rossoctl"
        assert s.enabled is True
        assert len(s.roles) == 1
        assert s.roles[0].name == "rossoctl-admin"

    def test_service_keycloak_system_client_account(self):
        """Keycloak system 'account' client: placeholder name resolved, no rossoctl type."""
        s = Service.model_validate(
            {
                "id": "account-client-uuid",
                "clientId": "account",
                "name": "${client_account}",
                "description": "${client_account_description}",
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": False,
                "attributes": {},
            }
        )
        assert s.id == "account-client-uuid"
        assert s.serviceId == "account"
        assert s.name == "account"
        assert s.description == "${client_account_description}"
        assert s.enabled is True
        assert s.type is None
        assert s.roles == []
        assert s.scopes == []

