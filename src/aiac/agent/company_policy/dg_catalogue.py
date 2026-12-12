"""Re-export of ``sentry.policy_split.dg_catalogue`` (s-and-p-team/sentry#14): the code lives in
sentry.

Patch the real module (``sentry.policy_split.dg_catalogue``), not this one: a patch here does not
reach the code."""

from sentry.policy_split.dg_catalogue import *  # noqa: F401,F403
