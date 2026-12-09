"""Re-export of ``sentry.rules_builder`` (s-and-p-team/sentry#14): the Policy Rules Builder lives in
sentry; only ``diagnostic_survey`` (it resolves the focal entities from aiac's IdP configuration
service) stays in aiac.

Patch the real module (``sentry.rules_builder``), not this one: a patch here does not reach the
code."""

from sentry.rules_builder import *  # noqa: F401,F403
from sentry.rules_builder import __all__  # noqa: F401,E402
