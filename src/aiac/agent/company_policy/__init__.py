"""Re-export of ``sentry.policy_split`` (s-and-p-team/sentry#14): the company-policy split lives in
sentry.

Patch the real module (``sentry.policy_split``), not this one: a patch here does not reach the code."""

from sentry.policy_split import *  # noqa: F401,F403
from sentry.policy_split import __all__  # noqa: F401,E402
