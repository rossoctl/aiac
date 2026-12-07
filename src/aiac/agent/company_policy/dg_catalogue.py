"""dg's rule catalogue, as the split needs it.

dg ships its catalogue as a plain JSON file (``rules_source.json``, ``{"rules": [{rule_id,
rule_name, rule_decision: {explanation}, event_type, ...}]}``); aiac reads that file and needs
nothing else of dg's code.
"""

from __future__ import annotations

import json
from pathlib import Path


def load_dg_catalogue(path: str | Path) -> dict[str, dict[str, str]]:
    """Each catalogue rule's id, with what the split's LLM needs of it: its name, what it guards
    (its decision's explanation) and its event type, in the file's order."""
    source = json.loads(Path(path).read_text())
    return {
        r["rule_id"]: {
            "name": r.get("rule_name", ""),
            "explanation": r.get("rule_decision", {}).get("explanation", ""),
            "event_type": r.get("event_type", ""),
        }
        for r in source.get("rules", [])
    }
