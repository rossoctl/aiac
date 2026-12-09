"""Re-export of ``sentry.policy_split.dg_vocabulary`` (s-and-p-team/sentry#14): the code lives in
sentry.

Patch the real module (``sentry.policy_split.dg_vocabulary``), not this one: a patch here does not
reach the code."""

from sentry.policy_split.dg_vocabulary import *  # noqa: F401,F403
