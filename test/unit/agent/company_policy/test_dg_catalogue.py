"""Unit tests for reading dg's rule catalogue from dg's API (``fetch_dg_catalogue``), against a fake
dg: an HTTP server on 127.0.0.1 in this process, answering ``GET /risk/rules`` as dg does."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from aiac.agent.company_policy import DgCatalogueUnavailable, fetch_dg_catalogue

# Two rules as dg serves them (its flattened serving shape), the second with fields left null.
RULES = [
    {
        "rule_id": "DG-001",
        "rule_name": "pii_to_untrusted_external",
        "categories": ["privacy"],
        "risk_level": "high",
        "enforcement": "block",
        "explanation": "PII to an untrusted destination.",
        "event_type": "external_sharing",
        "data_items": [{"regulatory_tags": ["PII"]}],
        "data_destinations": [],
        "allowed_actions": [],
        "rule_sources": [],
    },
    {
        "rule_id": "DG-007",
        "rule_name": None,
        "categories": [],
        "risk_level": None,
        "enforcement": None,
        "explanation": None,
        "event_type": None,
        "data_items": [],
        "data_destinations": [],
        "allowed_actions": [],
        "rule_sources": [],
    },
]


class FakeDg:
    """What the fake dg answers, and the requests it was sent."""

    def __init__(self) -> None:
        self.status = 200
        self.body: object = None  # None: dg's catalogue, a page of ``page_size`` rules at a time
        self.page_size = 200
        self.requests: list[tuple[str, dict, dict]] = []

    def answer(self, path: str, query: dict) -> tuple[int, bytes]:
        if self.body is not None:
            return self.status, self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode()
        if path != "/risk/rules":
            return 404, b'{"error": "not found"}'
        start = int(query.get("cursor", ["0"])[0])
        end = start + min(self.page_size, int(query.get("limit", ["50"])[0]))
        page = {
            "items": RULES[start:end],
            "next_cursor": str(end) if end < len(RULES) else None,
            "catalog_version": "1.0",
        }
        return self.status, json.dumps(page).encode()


@pytest.fixture
def dg() -> Iterator[tuple[str, FakeDg]]:
    fake = FakeDg()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server's name
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            fake.requests.append((url.path, query, dict(self.headers)))
            status, body = fake.answer(url.path, query)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/", fake
    finally:
        server.shutdown()
        server.server_close()


def test_the_catalogue_is_read_from_dgs_api_in_the_splits_shape(dg):
    url, fake = dg
    assert fetch_dg_catalogue(url) == {
        "DG-001": {
            "name": "pii_to_untrusted_external",
            "explanation": "PII to an untrusted destination.",
            "event_type": "external_sharing",
            "data_items": [{"regulatory_tags": ["PII"]}],
            "data_destinations": [],
            "enforcement": "block",
        },
        "DG-007": {
            "name": "",
            "explanation": "",
            "event_type": "",
            "data_items": [],
            "data_destinations": [],
            "enforcement": "",
        },
    }
    ((path, query, headers),) = fake.requests
    assert path == "/risk/rules" and query == {"limit": ["200"]}
    assert "Authorization" not in headers


def test_every_page_of_the_catalogue_is_read(dg):
    url, fake = dg
    fake.page_size = 1
    assert list(fetch_dg_catalogue(url)) == ["DG-001", "DG-007"]
    assert [q.get("cursor") for _, q, _ in fake.requests] == [None, ["1"]]


def test_a_token_is_sent_as_a_bearer_token(dg):
    url, fake = dg
    fetch_dg_catalogue(url, token="t0ken")
    assert fake.requests[0][2]["Authorization"] == "Bearer t0ken"


def test_an_unreachable_dg_is_no_catalogue():
    with socket.socket() as s:  # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(DgCatalogueUnavailable, match="unreachable"):
        fetch_dg_catalogue(f"http://127.0.0.1:{port}", timeout=2)


@pytest.mark.parametrize(
    ("status", "body", "match"),
    [
        (503, {"error": "catalog unavailable", "detail": "no ConfigMap"}, "answered 503"),
        (200, {"rules": RULES}, "not its rule catalogue"),
        (200, [RULES], "not its rule catalogue"),
        (200, {"items": [{"rule_name": "no id"}]}, "no id"),
        (200, b"<html>gateway</html>", "not JSON"),
    ],
)
def test_an_answer_that_is_not_the_catalogue_is_no_catalogue(dg, status, body, match):
    url, fake = dg
    fake.status, fake.body = status, body
    with pytest.raises(DgCatalogueUnavailable, match=match):
        fetch_dg_catalogue(url)
