"""Re-export of ``sentry.util.secrets`` (s-and-p-team/sentry#14): the code lives in sentry.

Patch the real module (``sentry.util.secrets``), not this one: a patch here does not reach the code."""

from sentry.util.secrets import *  # noqa: F401,F403
