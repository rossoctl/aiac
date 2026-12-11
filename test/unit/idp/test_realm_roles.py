"""Unit tests for aiac.idp.realm_roles: the realm roles read with a client's service account, from a
fake Keycloak on 127.0.0.1."""

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aiac.idp.realm_roles import KeycloakRealmRoles, RealmRoles, built_in_roles
from aiac.shared.secrets import Secret

SECRET = "test-client-secret-5e1b"


@pytest.fixture
def keycloak():
    requests: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, status: int, body) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):  # noqa: N802
            form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
            requests.append({"path": self.path, "form": form})
            if form.get("client_secret") != [SECRET]:
                return self._answer(401, {"error": "unauthorized_client"})
            self._answer(200, {"access_token": "tok-1"})

        def do_GET(self):  # noqa: N802
            requests.append({"path": self.path, "auth": self.headers.get("authorization")})
            if self.headers.get("authorization") != "Bearer tok-1":
                return self._answer(401, {"error": "unauthorized"})
            self._answer(
                200,
                [
                    {"name": n}
                    for n in ("tester", "offline_access", "developer", "uma_authorization", "default-roles-platform")
                ],
            )

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", requests
    server.shutdown()
    server.server_close()


def test_the_realm_roles_are_read_with_client_credentials_and_built_ins_left_out(keycloak, tmp_path):
    url, requests = keycloak
    secret_file = tmp_path / "secret"
    secret_file.write_text(SECRET + "\n")
    roles = KeycloakRealmRoles(url + "/", "platform", "sentry-policy", Secret(env="X", path=str(secret_file)))
    assert isinstance(roles, RealmRoles)
    assert roles.role_names() == ["developer", "tester"]
    token, listing = requests
    assert token["path"] == "/realms/platform/protocol/openid-connect/token"
    assert token["form"]["grant_type"] == ["client_credentials"]
    assert token["form"]["client_id"] == ["sentry-policy"]
    assert listing["path"] == "/admin/realms/platform/roles"


def test_the_client_secret_never_shows(tmp_path):
    roles = KeycloakRealmRoles("http://kc", "platform", "c", Secret(env="KEYCLOAK_CLIENT_SECRET", _literal=SECRET))
    assert SECRET not in repr(roles) and SECRET not in str(roles.__dict__)


def test_the_built_ins_are_per_realm():
    assert built_in_roles("dam") == {"offline_access", "uma_authorization", "default-roles-dam"}
