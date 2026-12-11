"""Data rules written from a policy's text: dg's rule template, filled from one sentence, and its check.

A written rule is dg's own rule object (``$defs/rule`` of dg's ``policy.schema.json``) with two more
fields, ``source_text`` (the sentence, verbatim) and ``unless`` (who it does not apply to), in the
subset of dg's fields a rule from text may use (lab-data-governance ``docs/policy-text-rules.md``):

- ``data_items``: one entry, naming the data by regulatory tags, entity types, one entity category
  or one classification level;
- ``data_lineage.transformations``: the states of the data it covers (``RAW``: not masked);
- ``data_destinations``: one entry, naming the destination by types, categories, a trust level or
  a trust (``TRUSTED``, ``UNTRUSTED``);
- ``event_type``, so that a sentence meaning a catalogue rule can write that rule whole;
- ``processing_agents``: an agent's policy's own agent, from its scope, and no other;
- ``unless``: the realm roles, or the agents, the rule does not apply to;
- ``rule_decision.enforcement_type``: what the policy asks for (``OUTCOMES``).

Each value is checked against the enum of dg's schema it comes from (``DgVocabulary``), never
against a list kept here; the fields and the outcomes are the contract's subset.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from typing import Any

import jsonschema

from .dg_vocabulary import DgVocabulary
from .models import DataRule

# What a policy may ask for, of the values of dg's enforcementTypeValues: the contract's subset.
OUTCOMES = ("block", "mask", "redact", "require_approval", "escalate")
# The fields of a written rule, of dg's rule format and the contract's two.
RULE_FIELDS = frozenset(
    {
        "rule_id",
        "rule_name",
        "rule_categories",
        "rule_sources",
        "source_text",
        "data_items",
        "data_lineage",
        "data_destinations",
        "event_type",
        "processing_agents",
        "unless",
        "rule_decision",
    }
)
DATA_FIELDS = ("regulatory_tags", "list_of_entities", "entities", "classification_level")
DESTINATION_FIELDS = (
    "data_destination_types",
    "data_destination_categories",
    "data_destination_trust_level",
    "data_destination_trust_level_category",
)
UNLESS_FIELDS = ("accessing_user_roles", "processing_agents")
# The template's constants: what dg's catalogue rules carry and a written rule has no sentence for.
RULE_CATEGORY = "data_exfiltration"
RISK_LEVEL = "high"
DOCUMENT_NAME = "Security policy"

Scope = Mapping[str, Any]
ORGANISATION: Scope = {"kind": "organisation"}


def agent_scope(name: str) -> dict[str, Any]:
    """One agent's policy's scope."""
    return {"kind": "agent", "processing_agents": [name]}


def scope_agents(scope: Scope) -> list[str]:
    """The agents a scope names: an agent's policy's own agent; none for the organisation."""
    return list(scope.get("processing_agents") or []) if scope.get("kind") == "agent" else []


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:48] or "rule"


def _values(values: list[str]) -> list[str]:
    """The values the model gave, in its order, each once, without blanks."""
    out: list[str] = []
    for v in values:
        v = v.strip() if isinstance(v, str) else v
        if v and v not in out:
            out.append(v)
    return out


def template(
    draft: DataRule, scope: Scope, policy_version: str = "", document_name: str = DOCUMENT_NAME
) -> list[dict[str, Any]]:
    """dg's rule template filled from one data rule of the split: one rule, or one per classification
    level when the sentence names several (a rule has one level). Ids and names are given by
    ``numbered``. Only the fields the sentence constrains are written."""
    data: dict[str, Any] = {}
    if tags := _values(draft.regulatory_tags):
        data["regulatory_tags"] = tags
    if entities := _values(draft.entity_types):
        data["list_of_entities"] = entities
    if draft.entity_category.strip():
        data["entities"] = [{"category": draft.entity_category.strip()}]
    destination: dict[str, Any] = {}
    if types := _values(draft.destination_types):
        destination["data_destination_types"] = types
    if categories := _values(draft.destination_categories):
        destination["data_destination_categories"] = categories
    if draft.destination_trust_level.strip():
        destination["data_destination_trust_level"] = draft.destination_trust_level.strip()
    if draft.destination_trust_level_category.strip():
        destination["data_destination_trust_level_category"] = draft.destination_trust_level_category.strip()
    unless: dict[str, Any] = {}
    if roles := _values(draft.unless_roles):
        unless["accessing_user_roles"] = roles
    if agents := _values(draft.unless_agents):
        unless["processing_agents"] = agents
    source: dict[str, Any] = {"document_name": document_name}
    if policy_version:
        source["version"] = policy_version
    out = []
    for level in _values(draft.classification_levels) or [None]:
        items = dict(data) if level is None else {**data, "classification_level": level}
        rule: dict[str, Any] = {
            "rule_id": "",
            "rule_name": "",
            "rule_categories": [RULE_CATEGORY],
            "rule_sources": [source],
            "source_text": draft.text,
        }
        if draft.event_type.strip():
            rule["event_type"] = draft.event_type.strip()
        if items:
            rule["data_items"] = [items]
        if states := _values(draft.transformations):
            rule["data_lineage"] = {"transformations": states}
        if destination:
            rule["data_destinations"] = [destination]
        if own := scope_agents(scope):
            rule["processing_agents"] = [{"agent_name": a} for a in own]
        if unless:
            rule["unless"] = unless
        rule["rule_decision"] = {
            "risk_level": RISK_LEVEL,
            "enforcement_type": draft.outcome.strip(),
            "allowed_actions": [],
            "explanation": draft.text,
            "confidence": 1.0,
        }
        out.append(rule)
    return out


def numbered(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rules with their ids (``R1`` ...) and names, unique within one write."""
    return [
        {**r, "rule_id": f"R{i}", "rule_name": f"r{i}_{_slug(r['source_text'])}"} for i, r in enumerate(rules, start=1)
    ]


def _rule_validator(vocabulary: DgVocabulary) -> tuple[jsonschema.protocols.Validator, set[str]]:
    """A validator of ``$defs/rule`` of dg's schema, and the contract's fields that schema does not
    have yet (an older dg's: ``source_text``, ``unless``), which are checked here instead."""
    schema = {
        "$schema": vocabulary.schema.get("$schema", "https://json-schema.org/draft/2020-12/schema"),
        "$defs": vocabulary.schema["$defs"],
        "$ref": "#/$defs/rule",
    }
    cls = jsonschema.validators.validator_for(schema)
    return cls(schema), {"source_text", "unless"} - set(vocabulary.rule_properties)


def _in(
    values: Any, allowed: list[str], where: str, errors: list[str], one: bool = False, of: str = "dg's values"
) -> None:
    """Each value one of ``allowed`` (a value of dg's schema, unless ``of`` says what else), none blank."""
    items = [values] if one else values
    if not one and (not isinstance(values, list) or not values):
        errors.append(f"{where}: must be a non-empty list")
        return
    for v in items:
        if v not in allowed:
            errors.append(f"{where}: {v!r} is not one of {of}")


def errors_of(
    rule: Mapping[str, Any],
    vocabulary: DgVocabulary,
    *,
    scope: Scope = ORGANISATION,
    agents: Collection[str] = (),
    roles: Collection[str] = (),
) -> list[str]:
    """Why a written rule is not one dg takes, empty when it is: against dg's schema (``$defs/rule``),
    the contract's subset of its fields and outcomes, the values of dg's enums, the scope (an agent's
    rule names that agent alone) and the agents and roles given (``unless`` names only those)."""
    errors: list[str] = []
    extra = sorted(set(rule) - RULE_FIELDS)
    if extra:
        errors.append(f"fields a rule from text does not use: {', '.join(extra)}")
    validator, own = _rule_validator(vocabulary)
    checked = {k: v for k, v in rule.items() if k not in own}
    for err in sorted(validator.iter_errors(checked), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "rule"
        errors.append(f"{where}: {err.message}")
    text = rule.get("source_text")
    if not isinstance(text, str) or not text.strip():
        errors.append("source_text: the sentence is missing")

    items = rule.get("data_items")
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict) or not items[0]:
        errors.append("data_items: a data rule names the data, in one entry")
    else:
        item = items[0]
        extra = sorted(set(item) - set(DATA_FIELDS))
        if extra:
            errors.append(f"data_items[0]: fields a rule from text does not use: {', '.join(extra)}")
        named = [f for f in DATA_FIELDS if f in item]
        if len(named) > 1:
            errors.append(
                f"data_items[0]: names the data in one way only, not {' and '.join(named)}: "
                "data of different kinds is one rule each"
            )
        if "regulatory_tags" in item:
            _in(item["regulatory_tags"], vocabulary.enum("regulatory_tags"), "regulatory_tags", errors)
        if "list_of_entities" in item:
            _in(item["list_of_entities"], vocabulary.enum("list_of_entities"), "list_of_entities", errors)
        if "entities" in item:
            ents = item["entities"]
            if not (
                isinstance(ents, list) and len(ents) == 1 and isinstance(ents[0], dict) and set(ents[0]) == {"category"}
            ):
                errors.append("entities: one entry, with its category only")
            else:
                _in(ents[0]["category"], vocabulary.enum("entity_category"), "entities[0].category", errors, one=True)
        if "classification_level" in item:
            _in(
                item["classification_level"],
                vocabulary.enum("classification_level"),
                "classification_level",
                errors,
                one=True,
            )

    lineage = rule.get("data_lineage")
    if lineage is not None:
        if not isinstance(lineage, dict) or set(lineage) != {"transformations"}:
            errors.append("data_lineage: transformations only")
        else:
            _in(lineage["transformations"], vocabulary.enum("transformations"), "transformations", errors)

    destinations = rule.get("data_destinations")
    if destinations is not None:
        if (
            not isinstance(destinations, list)
            or len(destinations) != 1
            or not isinstance(destinations[0], dict)
            or not destinations[0]
        ):
            errors.append("data_destinations: one entry, naming the destination")
        else:
            dest = destinations[0]
            extra = sorted(set(dest) - set(DESTINATION_FIELDS))
            if extra:
                errors.append(f"data_destinations[0]: fields a rule from text does not use: {', '.join(extra)}")
            for name in DESTINATION_FIELDS:
                if name in dest:
                    _in(
                        dest[name],
                        vocabulary.enum(name),
                        name,
                        errors,
                        one=name.endswith(("trust_level", "trust_level_category")),
                    )

    if "event_type" in rule:
        _in(rule["event_type"], vocabulary.enum("event_type"), "event_type", errors, one=True)

    own_agents = scope_agents(scope)
    named_agents = [a.get("agent_name") for a in rule.get("processing_agents") or [] if isinstance(a, dict)]
    if "processing_agents" in rule and (
        sorted(named_agents) != sorted(own_agents)
        or not own_agents
        or any(set(a) != {"agent_name"} for a in rule["processing_agents"])
    ):
        errors.append(f"processing_agents: a rule names only its policy's own agent ({own_agents or 'none'})")

    if "unless" in rule:
        unless = rule["unless"]
        if not isinstance(unless, dict) or not unless or set(unless) - set(UNLESS_FIELDS):
            errors.append("unless: accessing_user_roles or processing_agents, at least one")
        else:
            for name, known, of in (
                ("accessing_user_roles", roles, "the realm roles given"),
                ("processing_agents", agents, "the agents given"),
            ):
                if name in unless:
                    _in(unless[name], sorted(known), f"unless.{name}", errors, of=of)

    decision = rule.get("rule_decision")
    outcome = decision.get("enforcement_type") if isinstance(decision, dict) else None
    if outcome not in OUTCOMES or outcome not in vocabulary.enum("enforcement_type"):
        errors.append(
            f"rule_decision.enforcement_type: {outcome!r} is not an outcome a policy may ask for "
            f"({', '.join(OUTCOMES)})"
        )
    return list(dict.fromkeys(errors))
