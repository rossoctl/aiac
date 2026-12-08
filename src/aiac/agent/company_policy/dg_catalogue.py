"""dg's rule catalogue, as the split needs it, read from dg's API.

dg serves the catalogue it enforces (the ``rules_source.json`` its OPA policy was compiled from) at
``GET /risk/rules``: ``{"items": [{rule_id, rule_name, explanation, event_type, ...}],
"next_cursor", "catalog_version"}``, a page at a time. aiac reads it there and needs nothing else of
dg's code.

Fail closed: when dg cannot be reached or does not answer with its catalogue, ``fetch_dg_catalogue``
raises ``DgCatalogueUnavailable`` and returns no catalogue, so the split does not run and no data
rule is guessed. The caller logs it and keeps the rules it holds.
"""

from __future__ import annotations

import httpx

RULES_PATH = "/risk/rules"
# dg's own maximum page size (RISK_API_RISK_RULES_MAX_LIMIT's default): the fewest pages.
PAGE_LIMIT = 200
# A bound on the pages followed, so a dg that keeps answering a cursor cannot hold the caller.
MAX_PAGES = 100


class DgCatalogueUnavailable(RuntimeError):
    """dg's catalogue could not be read: dg unreachable, an error status, or an answer that is not
    its catalogue. The split must not run without it."""


def _fields(rule: dict) -> dict:
    """What the split's LLM needs of a catalogue rule: its name, what it guards (its decision's
    explanation), its event type, and the fields it matches on (its data, its destinations and its
    enforcement), so that a sentence meaning it can write it whole; and what a written rule is
    compared with to tell that it is this rule."""
    return {
        "name": rule.get("rule_name") or "",
        "explanation": rule.get("explanation") or "",
        "event_type": rule.get("event_type") or "",
        "data_items": list(rule.get("data_items") or []),
        "data_destinations": list(rule.get("data_destinations") or []),
        "enforcement": rule.get("enforcement") or "",
    }


def fetch_dg_catalogue(
    base_url: str, token: str | None = None, timeout: float = 10.0
) -> dict[str, dict]:
    """Each rule of dg's catalogue, by id (``DG-001`` ...), with its ``name``, ``explanation``,
    ``event_type``, ``data_items``, ``data_destinations`` and ``enforcement``, in dg's order (by id),
    read from dg's API at ``base_url`` (e.g. ``http://data-governance-ui.data-governance:8080``).
    dg's API asks for no credentials; a ``token``, when given, is sent as a bearer token for a dg
    behind an authenticating proxy.

    Raises ``DgCatalogueUnavailable`` when dg cannot be reached, answers an error, or answers
    something that is not its catalogue; never returns a partial catalogue."""
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = base_url.rstrip("/") + RULES_PATH
    catalogue: dict[str, dict] = {}
    cursor: str | None = None
    try:
        with httpx.Client(timeout=timeout, headers=headers) as client:
            for _ in range(MAX_PAGES):
                params: dict[str, str | int] = {"limit": PAGE_LIMIT}
                if cursor is not None:
                    params["cursor"] = cursor
                response = client.get(url, params=params)
                if response.status_code != 200:
                    raise DgCatalogueUnavailable(
                        f"dg answered {response.status_code} at {url}: {response.text[:200]}")
                page = response.json()
                items = page.get("items") if isinstance(page, dict) else None
                if not isinstance(items, list):
                    raise DgCatalogueUnavailable(f"dg's answer at {url} is not its rule catalogue")
                for rule in items:
                    if not isinstance(rule, dict) or not isinstance(rule.get("rule_id"), str):
                        raise DgCatalogueUnavailable(f"dg's catalogue at {url} holds a rule with no id")
                    catalogue[rule["rule_id"]] = _fields(rule)
                cursor = page.get("next_cursor")
                if not cursor:
                    return catalogue
    except httpx.HTTPError as err:
        raise DgCatalogueUnavailable(f"dg is unreachable at {url}: {type(err).__name__}: {err}") from err
    except ValueError as err:  # a body that is not JSON
        raise DgCatalogueUnavailable(f"dg's answer at {url} is not JSON") from err
    raise DgCatalogueUnavailable(f"dg's catalogue at {url} did not end within {MAX_PAGES} pages")
