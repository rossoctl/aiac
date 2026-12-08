"""The HTTP APIs the DAM integration calls: DAM's internal Sentry API and Sentry's data check.

Both are JSON with a bearer token. A non-2xx answer raises ``DamError`` with its status; a call that
gets no answer at all (DAM down, a refused connection, a timeout) raises the transport error. Each
client counts both, so the loop can tell a DAM that answers from a DAM that is unreachable
(``succeeded``, ``answered`` and ``unreachable``, reset by the loop). The token is read from its ``Secret`` on each
call and never logged.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from aiac.shared.secrets import Secret


class DamError(Exception):
    """DAM, or the data check, answered a call with a non-2xx status."""

    def __init__(self, method: str, path: str, status: int, error: str = "", message: str = "") -> None:
        super().__init__(f"{method} {path}: {status} {error} {message}".strip())
        self.status, self.error, self.message = status, error, message


class JsonApi:
    """A JSON API with a bearer token; a non-2xx answer raises ``DamError``."""

    def reset_counts(self) -> None:
        self.succeeded = self.answered = self.unreachable = 0

    def __init__(self, base_url: str, token: Secret | str, timeout: float = 15.0) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token if isinstance(token, Secret) else Secret(env="token", _literal=token)
        self.timeout = timeout
        self.succeeded = 0  # calls answered with a 2xx
        self.answered = 0  # calls that got an HTTP answer, 2xx or not
        self.unreachable = 0  # calls that got none

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.base_url!r})"

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        request = urllib.request.Request(
            self.base_url + path,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"authorization": f"Bearer {self._token.value()}", "content-type": "application/json",
                     "accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                self.answered += 1
                self.succeeded += 1
                return json.load(response)
        except urllib.error.HTTPError as err:
            self.answered += 1
            try:
                answer = json.loads(err.read() or b"{}")
            except ValueError:
                answer = {}
            answer = answer if isinstance(answer, dict) else {}
            raise DamError(method, path, err.code, str(answer.get("error") or ""),
                           str(answer.get("message") or "")[:300]) from None
        except OSError:  # URLError, a refused connection, a timeout
            self.unreachable += 1
            raise


class DamApi(JsonApi):
    """DAM's internal Sentry API: an agent's MCP Connections and their tool rules, the company
    security policy and the company rules."""

    def connections(self, agent_id: str) -> list[dict]:
        """The agent's MCP Connections, each with its host, the tools DAM read from the server
        (None when it has not yet), their operations and the current rules."""
        quoted = urllib.parse.quote(agent_id, safe="")
        return self._call("GET", f"/internal/sentry/agents/{quoted}/tool-rules").get("connections") or []

    def put_rules(self, agent_id: str, connection_id: str, rules: list[dict]) -> dict:
        """Replace the description's rules of one Connection: {written, unchanged, removed, skipped}."""
        path = (f"/internal/sentry/agents/{urllib.parse.quote(agent_id, safe='')}"
                f"/connections/{urllib.parse.quote(connection_id, safe='')}/tool-rules")
        return self._call("PUT", path, {"rules": rules})

    def company_policy(self) -> dict:
        """The company security policy an operator wrote in DAM: {text, version, rulesVersion, rules}, where
        rules are the company rules DAM holds now, of version rulesVersion."""
        return self._call("GET", "/internal/sentry/company-policy")

    def put_company_rules(self, version: int, rules: list[dict]) -> dict:
        """Replace DAM's company rules with the access-control rules of one policy version: {version, written}.
        DAM answers 409 (stale-version) when the policy is no longer at that version."""
        return self._call("PUT", "/internal/sentry/company-rules", {"version": version, "rules": rules})

    def agent_policy(self, agent_id: str) -> dict:
        """One Agent's policy, written by its owner in DAM: {agentId, text, version, rulesVersion,
        rules}, where rules are the agent policy rules DAM holds now, of version rulesVersion. Before
        the owner saves one, text is "" and version 0. 404 for an Agent DAM does not hold, 409
        (sentry-off) when Sentry is off for it."""
        return self._call("GET", f"/internal/sentry/agents/{urllib.parse.quote(agent_id, safe='')}/policy")

    def put_agent_policy_rules(self, agent_id: str, version: int, rules: list[dict]) -> dict:
        """Replace one Agent's policy rules with those of one version of its policy: {version,
        written}. DAM answers 409 (stale-version) when the Agent's policy has a newer version."""
        path = f"/internal/sentry/agents/{urllib.parse.quote(agent_id, safe='')}/policy-rules"
        return self._call("PUT", path, {"version": version, "rules": rules})


class DataCheckApi(JsonApi):
    """Sentry's data check: the data rules it holds, the company security policy's
    (``/v1/data-rules``) and each Agent's policy's (``/v1/data-rules/agents/{id}``)."""

    @staticmethod
    def _path(agent_id: str | None) -> str:
        if agent_id is None:
            return "/v1/data-rules"
        return f"/v1/data-rules/agents/{urllib.parse.quote(agent_id, safe='')}"

    def data_rules(self, agent_id: str | None = None) -> dict | None:
        """{version, rules} as the data check holds them, the company's or, with ``agent_id``, that
        Agent's; None when it holds none yet."""
        try:
            return self._call("GET", self._path(agent_id))
        except DamError as err:
            if err.status == 404:
                return None
            raise

    def put_data_rules(self, version: int, rules: list[dict], agent_id: str | None = None) -> dict:
        """Replace the data rules, the company's or, with ``agent_id``, that Agent's, with those of
        one policy version: {version, rules}. 409 when the data check holds a newer version."""
        return self._call("PUT", self._path(agent_id), {"version": version, "rules": rules})
