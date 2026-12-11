"""A secret read from a mounted file or from an environment variable, never shown.

``secret_from_env("X")`` reads the file named by ``X_FILE`` when that is set (a mounted Kubernetes
Secret, read again on every ``value()`` so a rotated Secret is picked up), else the value of ``X``.
The value never appears in a ``repr``, a ``str`` or a log line: only where it comes from does.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Secret:
    """A secret's source: a file (``path``) or a literal value given in the environment."""

    env: str
    path: str | None = None
    _literal: str = ""

    def __repr__(self) -> str:
        return f"Secret({self.source})"

    __str__ = __repr__

    @property
    def source(self) -> str:
        """Where the secret comes from, safe to log: ``file <path>``, ``env <NAME>`` or ``unset``."""
        if self.path:
            return f"file {self.path}"
        return f"env {self.env}" if self._literal else "unset"

    @property
    def is_set(self) -> bool:
        return bool(self.path or self._literal)

    def value(self) -> str:
        """The secret, stripped of surrounding whitespace; empty when unset. A file that cannot be
        read raises ``OSError``."""
        if self.path:
            return Path(self.path).read_text(encoding="utf-8").strip()
        return self._literal.strip()


def secret_from_env(name: str) -> Secret:
    """The secret ``name``: from the file at ``{name}_FILE`` when set, else from ``{name}``."""
    path = os.environ.get(f"{name}_FILE", "").strip()
    if path:
        return Secret(env=name, path=path)
    return Secret(env=name, _literal=os.environ.get(name, ""))
