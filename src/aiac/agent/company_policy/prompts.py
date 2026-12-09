"""Re-export of ``sentry.policy_split.prompts`` (s-and-p-team/sentry#14): the code lives in sentry.

Patch the real module (``sentry.policy_split.prompts``), not this one: a patch here does not reach
the code."""

from sentry.policy_split.prompts import *  # noqa: F401,F403
