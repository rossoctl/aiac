"""Policy-text sources for the Policy Rules Builder.

Phase 1 reads the whole policy file from ``AIAC_POLICY_FILE``. The ``PolicySource``
protocol is the seam Phase 2 (ChromaDB RAG) plugs a ``ChromaPolicySource`` into,
without changing callers.

A caller that holds the policy text itself (an integration that gets its organisation
policy from its platform, not from a file) gives it for the calls it makes with
``policy_text(text)``: inside that block, ``get_policy_source()`` answers that text and
no file is read. The text is held in a context variable, so it is the caller's own
(its thread or task) and never leaks into another caller's decisions.
"""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Protocol

_DEFAULT_POLICY_FILE = "/etc/aiac/policy.md"

# The policy text a caller gave with ``policy_text``; None outside such a block.
_GIVEN: ContextVar[str | None] = ContextVar("aiac_prb_policy_text", default=None)


class PolicySource(Protocol):
    def fetch(self) -> str: ...


class FilePolicySource:
    def fetch(self) -> str:
        path = Path(os.getenv("AIAC_POLICY_FILE", _DEFAULT_POLICY_FILE))
        # Missing / unreadable -> OSError propagates (no retry, no silent []).
        return path.read_text(encoding="utf-8")


class TextPolicySource:
    """A policy text given in-process."""

    def __init__(self, text: str) -> None:
        self.text = text

    def fetch(self) -> str:
        return self.text


@contextmanager
def policy_text(text: str) -> Iterator[None]:
    """The Policy Rules Builder calls made inside this block read ``text`` as the policy."""
    token = _GIVEN.set(text)
    try:
        yield
    finally:
        _GIVEN.reset(token)


def get_policy_source() -> PolicySource:
    given = _GIVEN.get()
    return TextPolicySource(given) if given is not None else FilePolicySource()
