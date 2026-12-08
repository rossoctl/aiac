"""The Company Policy Splitter: a company security policy, one plain-language text, split into the
rules Sentry enforces on an agent's tool calls.

- **Role rules** (aiac): who may make which operations, or use which agent. Each names the
  operations or the agents it covers, by the names it was given, the roles it names, and its kind:
  a ``grant`` opens the operations to a person holding one of the roles ("may", "can"), a
  ``restrict`` refuses them to a person holding none ("only", "used by ... only").
- **Data rules** (dg): which data may go where. Each maps onto rules of dg's catalogue
  (``DG-001`` ...), so dg's verdict decides them as it decides its shipped rules.
- **Unmatched**: sentences neither kind expresses, kept for review, never silently dropped.

``split`` is one LLM pass. Each rule's text is the verbatim clause of the policy that states it
(``quoted``: a rule whose text is not is asked for once more; still not, it is refused and reported
in unmatched, never quoted by a guess), and each role rule is a grant or a restrict as the model
classified it (``classified``: a rule whose kind is unclear is refused and reported in unmatched as
``kind unclear: <text>``, never guessed). ``checked`` then moves every rule that names something not
given to unmatched, so no rule is enforced in part.

The same component splits a company's policy and one agent's: for an agent's policy, the caller
gives that agent alone as the agents, and its own operations.

The component knows no platform: the caller gives the policy text, the operations (name ->
description), the agents (name -> description), the roles and dg's catalogue (id -> describing
fields, read from dg's API by ``fetch_dg_catalogue``, which raises ``DgCatalogueUnavailable`` rather
than return no catalogue: then the split does not run), and maps the Split onto its own enforcement
points.
"""

from .dg_catalogue import DgCatalogueUnavailable, fetch_dg_catalogue
from .models import DataRule, RoleRule, Split
from .split import KIND_UNCLEAR, NOT_VERBATIM, checked, classified, quoted, refused, split, unclear

__all__ = ["KIND_UNCLEAR", "NOT_VERBATIM", "DataRule", "DgCatalogueUnavailable", "RoleRule", "Split", "checked",
           "classified", "fetch_dg_catalogue", "quoted", "refused", "split", "unclear"]
