"""The policy-text scenarios' ``match``: how a split's output is compared with a scenario's expected
rules, unclear sentences and access-control sentences, as lab-data-governance
``docs/policy-text-rules.md`` section 5 ("``match``: the split's rules") defines it.

A minimal checker of aiac's own, until dg's reusable one is available: ``mismatches`` returns why
a split does not match, empty when it does.
"""

from __future__ import annotations

import itertools
from collections.abc import Mapping, Sequence
from typing import Any

LIST_FIELDS = ("regulatory_tags", "list_of_entities", "types", "categories", "transformations")
DATA_FIELDS = ("regulatory_tags", "list_of_entities", "entity_category", "classification_level")
DESTINATION_FIELDS = ("types", "categories", "trust_level", "trust_level_category", "event_type")
_DEST = {
    "types": "data_destination_types",
    "categories": "data_destination_categories",
    "trust_level": "data_destination_trust_level",
    "trust_level_category": "data_destination_trust_level_category",
}
_ABSENT = object()


def normal(rule: Mapping[str, Any], scope: Mapping[str, Any]) -> dict[str, Any]:
    """A rule in the normal form: one record, a field it does not name absent."""
    out: dict[str, Any] = {"source_text": rule.get("source_text")}
    item = (rule.get("data_items") or [{}])[0]
    for name in ("regulatory_tags", "list_of_entities", "classification_level"):
        if name in item:
            out[name] = item[name]
    if item.get("entities"):
        out["entity_category"] = item["entities"][0].get("category")
    dest = (rule.get("data_destinations") or [{}])[0]
    for name, field in _DEST.items():
        if field in dest:
            out[name] = dest[field]
    if "event_type" in rule:
        out["event_type"] = rule["event_type"]
    if "transformations" in (rule.get("data_lineage") or {}):
        out["transformations"] = rule["data_lineage"]["transformations"]
    agents = [a.get("agent_name") for a in rule.get("processing_agents") or []]
    if scope.get("kind") == "agent":
        agents += [a for a in scope.get("processing_agents") or [] if a not in agents]
    if agents:
        out["processing_agents"] = agents
    if "unless" in rule:
        out["unless"] = rule["unless"]
    if "enforcement_type" in (rule.get("rule_decision") or {}):
        out["enforcement_type"] = rule["rule_decision"]["enforcement_type"]
    return out


def _key(value: Any) -> Any:
    if isinstance(value, list):
        return frozenset(_key(v) for v in value)
    if isinstance(value, dict):
        return frozenset((k, _key(v)) for k, v in value.items())
    return value


def merged(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rules that differ in exactly one list field merged into one with the union of that list, until
    no two can be."""
    rules = [dict(r) for r in rules]
    changed = True
    while changed:
        changed = False
        for i, j in itertools.combinations(range(len(rules)), 2):
            a, b = rules[i], rules[j]
            if set(a) != set(b):
                continue
            differ = [k for k in a if _key(a[k]) != _key(b[k])]
            if len(differ) == 1 and differ[0] in LIST_FIELDS:
                name = differ[0]
                a[name] = list(dict.fromkeys([*a[name], *b[name]]))
                del rules[j]
                changed = True
                break
    return rules


def holds(constraint: Mapping[str, Any], value: Any = _ABSENT) -> bool:
    """Whether a field's value (``_ABSENT`` when it is not named) meets one constraint."""
    present = value is not _ABSENT
    if constraint.get("absent"):
        return not present
    if "equals" in constraint:
        return present and _key(value) == _key(constraint["equals"])
    as_set = {_key(v) for v in value} if isinstance(value, list) else {_key(value)}
    if constraint.get("optional"):
        return not present or as_set <= set(constraint.get("within", []))
    if not present:
        return False
    within = set(constraint.get("within", as_set))
    if "includes" in constraint:
        return set(constraint["includes"]) <= as_set <= within
    if "includes_any" in constraint:
        return bool(set(constraint["includes_any"]) & as_set) and as_set <= within
    raise ValueError(f"unknown constraint {constraint}")


def _alternative(rule: Mapping[str, Any], alternatives: Sequence[Mapping[str, Any]], fields: Sequence[str]) -> bool:
    """Whether one alternative holds: each field it names holds, and each of ``fields`` it does not
    name is absent."""
    for alt in alternatives:
        if all(holds(c, rule.get(f, _ABSENT)) for f, c in alt.items()) and all(
            f not in rule for f in fields if f not in alt
        ):
            return True
    return False


def rule_matches(rule: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    """Whether a split's normal rule meets an expected rule's constraints."""
    for name, constraint in expected.items():
        if name == "same_as_catalogue_rule":
            continue
        if name == "data":
            if not _alternative(rule, constraint, DATA_FIELDS):
                return False
        elif name == "destination":
            if not _alternative(rule, constraint, DESTINATION_FIELDS):
                return False
        elif not holds(constraint, rule.get(name, _ABSENT)):
            return False
    return True


def _pairs(rules: list[dict], expected: dict[str, dict]) -> dict[str, int] | None:
    """A one-to-one pairing of the expected rules with the split's, each holding on its partner."""
    names = list(expected)
    if len(names) != len(rules):
        return None
    for order in itertools.permutations(range(len(rules))):
        if all(rule_matches(rules[i], expected[n]) for n, i in zip(names, order, strict=True)):
            return dict(zip(names, order, strict=True))
    return None


def _same_sentence(a: str, b: str) -> bool:
    return a.strip().rstrip(".!?").strip() == b.strip().rstrip(".!?").strip()


def mismatches(
    match: Mapping[str, Any],
    scope: Mapping[str, Any],
    data_rules: list[dict],
    reported: list[tuple[str, str]],
    role_texts: list[str],
) -> list[str]:
    """Why a split's output does not meet a scenario's ``match``, empty when it does.

    ``data_rules`` are the split's data rules (dg's format), ``reported`` its reported sentences as
    (text, reason), and ``role_texts`` the texts of its access-control rules."""
    out = []
    rules = merged([normal(r, scope) for r in data_rules])
    expected = match.get("rules") or {}
    if _pairs(rules, expected) is None:
        out.append(f"rules: {len(rules)} after merging, {len(expected)} expected, and no one-to-one pairing holds")
    unclear = match.get("unclear") or {"must_report": [], "may_report": []}
    texts = [t for t, _ in reported]
    for slot in unclear.get("must_report", []):
        if not any(t in slot for t in texts):
            out.append(f"unclear: none of {slot} is reported")
    for text, reason in reported:
        if text not in unclear.get("may_report", []):
            out.append(f"unclear: {text!r} is reported, and may not be")
        if not (reason or "").strip():
            out.append(f"unclear: {text!r} has no reason")
    for route in (match.get("elsewhere") or {}).get("must_route", []):
        if not any(_same_sentence(t, route["text"]) for t in role_texts):
            out.append(f"elsewhere: {route['text']!r} is not an access-control rule")
        if any(_same_sentence(r.get("source_text") or "", route["text"]) for r in data_rules):
            out.append(f"elsewhere: {route['text']!r} is written to dg")
    return out
