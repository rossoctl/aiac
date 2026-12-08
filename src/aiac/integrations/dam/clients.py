"""The HTTP APIs the DAM integration calls: DAM's internal Sentry API and dg's API.

Both are JSON with a bearer token (dg's only when it takes one). A non-2xx answer raises
``DamError`` with its status (and dg's ``errors``, when it lists them); a call that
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
    """DAM, or dg, answered a call with a non-2xx status. ``errors``: every reason dg gave for
    refusing a write (422), when it gave them."""

    def __init__(self, method: str, path: str, status: int, error: str = "", message: str = "",
                 errors: list[str] | None = None) -> None:
        super().__init__(f"{method} {path}: {status} {error} {message}".strip())
        self.status, self.error, self.message = status, error, message
        self.errors = errors or []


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
            headers={"content-type": "application/json", "accept": "application/json",
                     **({"authorization": f"Bearer {token}"} if (token := self._token.value()) else {})},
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
            errors = answer.get("errors")
            raise DamError(method, path, err.code, str(answer.get("error") or ""),
                           str(answer.get("message") or "")[:300],
                           [str(e)[:300] for e in errors][:50] if isinstance(errors, list) else None) from None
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


class DgApi(JsonApi):
    """dg's API, as Sentry writes to it: the data rules of a policy version, the organisation's
    (``/risk/rules/written/organisation``) or one agent's (``/risk/rules/written/agents/{agent}``),
    and the destination catalogue's entries of one source (``/risk/destinations/{source}``)."""

    @staticmethod
    def _written(agent: str | None) -> str:
        if agent is None:
            return "/risk/rules/written/organisation"
        return f"/risk/rules/written/agents/{urllib.parse.quote(agent, safe='')}"

    def written(self, agent: str | None = None) -> dict | None:
        """What dg holds for the scope, {policy, scope, writer, rules, unclear}; None before any write."""
        try:
            return self._call("GET", self._written(agent))
        except DamError as err:
            if err.status == 404:
                return None
            raise

    def put_written(self, body: dict, agent: str | None = None) -> dict:
        """Replace the scope's rules with the write's, all or none: 422 refused (``errors``), 502 not
        published; either way dg keeps the rules it had."""
        return self._call("PUT", self._written(agent), body)

    def destinations(self) -> list[dict]:
        """Every catalogue entry dg holds, each with its source."""
        return self._call("GET", "/risk/destinations").get("entries") or []

    def put_destinations(self, source: str, entries: list[dict]) -> dict:
        """Replace every entry of ``source`` with ``entries``, all or none (422 when refused)."""
        return self._call("PUT", f"/risk/destinations/{urllib.parse.quote(source, safe='')}", {"entries": entries})
