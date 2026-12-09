"""Re-export of ``sentry.rules_builder.prompts`` (s-and-p-team/sentry#14): the code lives in sentry.

Patch the real module (``sentry.rules_builder.prompts``), not this one: a patch here does not reach
the code."""

from sentry.rules_builder.prompts import *  # noqa: F401,F403
