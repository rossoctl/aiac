"""Re-export of ``sentry.util.upstream`` (s-and-p-team/sentry#14): the code lives in sentry.

Patch the real module (``sentry.util.upstream``), not this one: a patch here does not reach the
code."""

from sentry.util.upstream import *  # noqa: F401,F403
