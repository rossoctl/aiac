"""dg's rule vocabulary, as the split needs it: dg's rule schema and its entity types, read as data.

A data rule the split writes is dg's own rule object (``policy.schema.json``, ``$defs/rule``) with
the sentence it comes from (``source_text``) and who it does not apply to (``unless``). Its field
values are dg's: the regulatory tags, entity categories, classification levels, transformations,
destination types and categories, trust levels and event types are the enums of dg's schema, and
the entity types are the ``TAG`` column of dg's entity list
(``EntityTypesForTokenClassification_with_tags.csv``), with each one's name, category and tags.
Neither is copied into aiac: ``fetch_dg_vocabulary`` reads both from a path or a URL the caller
configures, as ``fetch_dg_catalogue`` reads the catalogue from dg's API.

The two are checked against each other: every entity type of the list must be one of the schema's
``entityTypeValues``, and every category one of its ``categoryValues``. A list and a schema that
disagree are two versions of dg, and the vocabulary is refused rather than mixed.

Fail closed: when either cannot be read, or is not what it should be, ``fetch_dg_vocabulary``
raises ``DgVocabularyUnavailable``, so the split does not run and no data rule is written from a
vocabulary it does not have.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

import httpx

# The enums of dg's schema a written rule's fields take their values from, by the field they fill.
ENUMS = {
    "regulatory_tags": "regulatoryTagsValues",
    "list_of_entities": "entityTypeValues",
    "entity_category": "categoryValues",
    "classification_level": "classificationLevelValues",
    "transformations": "transformationTypeValues",
    "data_destination_types": "dataDestinationTypeValues",
    "data_destination_categories": "dataCategoryValues",
    "data_destination_trust_level": "trustLevelValues",
    "data_destination_trust_level_category": "trustLevelCategoryValues",
    "event_type": "eventTypeValues",
    "enforcement_type": "enforcementTypeValues",
    "rule_categories": "ruleCategoriesValues",
    "risk_level": "riskLevelValues",
}
# The entity list's columns the split reads.
_TAG, _NAME, _CATEGORY, _TAGS, _ALIASES, _DESCRIPTION = (
    "TAG",
    "Entity Type",
    "Category",
    "regulatory_tags",
    "Included old entity types (for Purple)",
    "Entity type description",
)


class DgVocabularyUnavailable(RuntimeError):
    """dg's schema or entity list could not be read, or they are not what they should be. The
    split must not run without them."""


@dataclass(frozen=True)
class EntityType:
    """One entity type of dg's entity list: its code (``TAG``), name, category and regulatory tags,
    and the names it covers, when the list gives them."""

    tag: str
    name: str
    category: str
    regulatory_tags: tuple[str, ...]
    covers: str = ""


@dataclass(frozen=True)
class DgVocabulary:
    """dg's rule schema (the parsed ``policy.schema.json``) and its entity types."""

    schema: Mapping[str, Any]
    entities: tuple[EntityType, ...]
    digest: str = field(default="", compare=False)

    def enum(self, field_name: str) -> list[str]:
        """The values a written rule's field may take, in the schema's order, from the enum of dg's
        schema that field uses (``ENUMS``). The schema's empty value ``""`` is never one."""
        values = self.schema["$defs"][ENUMS[field_name]]["enum"]
        return [v for v in values if v != ""]

    @cached_property
    def rule_properties(self) -> frozenset[str]:
        """The fields dg's rule format has."""
        return frozenset(self.schema["$defs"]["rule"]["properties"])

    def for_prompt(self) -> dict[str, Any]:
        """The vocabulary as the split's LLM is given it: each field's values, the entity types with
        their names, categories and tags, and which entity types each tag and category holds."""
        tags = {t: [e.tag for e in self.entities if t in e.regulatory_tags] for t in self.enum("regulatory_tags")}
        categories = {c: [e.tag for e in self.entities if e.category == c] for c in self.enum("entity_category")}
        entity_types = {}
        for e in self.entities:
            line = f"{e.name} ({e.category}; {', '.join(e.regulatory_tags)})"
            entity_types[e.tag] = f"{line}: {e.covers}" if e.covers else line
        out: dict[str, Any] = {
            "regulatory_tags": {t: {"entity_types": members} for t, members in tags.items()},
            "entity_types": entity_types,
            "entity_categories": categories,
        }
        for name in (
            "classification_level",
            "transformations",
            "data_destination_types",
            "data_destination_categories",
            "data_destination_trust_level",
            "data_destination_trust_level_category",
            "event_type",
        ):
            out[name] = self.enum(name)
        description = self.schema["$defs"][ENUMS["classification_level"]].get("description")
        if description:
            out["classification_level_order"] = description
        return out


def _read(source: str, token: str | None, timeout: float) -> bytes:
    """The bytes at ``source``: an ``http(s)://`` URL (a bearer ``token`` when given), else a path."""
    if source.startswith(("http://", "https://")):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            response = httpx.get(source, headers=headers, timeout=timeout)
        except httpx.HTTPError as err:
            raise DgVocabularyUnavailable(f"{source} is unreachable: {type(err).__name__}: {err}") from err
        if response.status_code != 200:
            raise DgVocabularyUnavailable(f"{source} answered {response.status_code}: {response.text[:200]}")
        return response.content
    try:
        return Path(source).read_bytes()
    except OSError as err:
        raise DgVocabularyUnavailable(f"{source} cannot be read: {err}") from err


def parse_schema(raw: bytes, source: str = "the schema") -> dict[str, Any]:
    """dg's rule schema, checked to have the rule format and every enum a written rule uses."""
    try:
        schema = json.loads(raw)
    except ValueError as err:
        raise DgVocabularyUnavailable(f"{source} is not JSON") from err
    defs = schema.get("$defs") if isinstance(schema, dict) else None
    if not isinstance(defs, dict) or not isinstance((defs.get("rule") or {}).get("properties"), dict):
        raise DgVocabularyUnavailable(f"{source} is not dg's rule schema: it has no $defs/rule")
    missing = sorted(name for name in ENUMS.values() if not isinstance((defs.get(name) or {}).get("enum"), list))
    if missing:
        raise DgVocabularyUnavailable(f"{source} has no enum {', '.join(missing)}")
    return schema


def _json_rows(raw: bytes, source: str) -> list[dict[str, str]] | None:
    """The entity list as CSV-shaped rows when ``raw`` is dg's JSON form, else None (not JSON)."""
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    items = doc.get("entity_types") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise DgVocabularyUnavailable(f"{source} is JSON but has no entity_types list")
    rows = []
    for item in items:
        if not {"tag", "entity_type", "category", "regulatory_tags"} <= set(item):
            raise DgVocabularyUnavailable(
                f"{source} has an entity type without tag, entity_type, category and regulatory_tags"
            )
        rows.append(
            {
                _TAG: str(item["tag"]),
                _NAME: str(item["entity_type"]),
                _CATEGORY: str(item["category"]),
                _TAGS: json.dumps(list(item["regulatory_tags"] or [])),
                _DESCRIPTION: str(item.get("description") or ""),
            }
        )
    return rows


def parse_entities(raw: bytes, schema: Mapping[str, Any], source: str = "the entity list") -> tuple[EntityType, ...]:
    """dg's entity types, checked against the schema: each code one of its ``entityTypeValues``, each
    category one of its ``categoryValues``, each tag one of its ``regulatoryTagsValues``.

    The list is either dg's CSV file, or the JSON dg serves at ``GET /risk/rules/entity-types``:
    ``{"entity_types": [{"tag", "entity_type", "category", "regulatory_tags": [...], "description"}]}``."""
    rows = _json_rows(raw, source)
    if rows is None:
        try:
            reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
            rows = list(reader)
        except (UnicodeDecodeError, csv.Error) as err:
            raise DgVocabularyUnavailable(f"{source} is not a CSV: {err}") from err
        if not {_TAG, _NAME, _CATEGORY, _TAGS} <= set(reader.fieldnames or ()):
            raise DgVocabularyUnavailable(f"{source} has no {_TAG}, {_NAME}, {_CATEGORY} and {_TAGS} columns")
    defs = schema["$defs"]
    known = {
        name: set(defs[ENUMS[name]]["enum"]) - {""}
        for name in ("list_of_entities", "entity_category", "regulatory_tags")
    }
    out = []
    for row in rows:
        tag = (row.get(_TAG) or "").strip()
        if not tag:
            continue
        try:
            tags = tuple(json.loads(row.get(_TAGS) or "[]"))
        except ValueError as err:
            raise DgVocabularyUnavailable(f"{source}: {tag}'s regulatory_tags are not a JSON list") from err
        entity = EntityType(
            tag=tag,
            name=(row.get(_NAME) or "").strip(),
            category=(row.get(_CATEGORY) or "").strip(),
            regulatory_tags=tags,
            covers=(row.get(_ALIASES) or row.get(_DESCRIPTION) or "").strip().strip("[]"),
        )
        if tag not in known["list_of_entities"]:
            raise DgVocabularyUnavailable(f"{source} and the schema disagree: {tag} is not an entityTypeValues")
        if entity.category not in known["entity_category"]:
            raise DgVocabularyUnavailable(
                f"{source} and the schema disagree: {tag}'s category {entity.category!r} is not a categoryValues"
            )
        if set(tags) - known["regulatory_tags"]:
            raise DgVocabularyUnavailable(
                f"{source} and the schema disagree: {tag}'s tags {list(tags)} are not all regulatoryTagsValues"
            )
        out.append(entity)
    return tuple(out)


def vocabulary_of(
    schema_raw: bytes, entities_raw: bytes, schema_source: str = "the schema", entities_source: str = "the entity list"
) -> DgVocabulary:
    """The vocabulary from the schema's and the entity list's bytes."""
    schema = parse_schema(schema_raw, schema_source)
    entities = parse_entities(entities_raw, schema, entities_source)
    digest = hashlib.sha256(schema_raw + b"\0" + entities_raw).hexdigest()[:16]
    return DgVocabulary(schema=schema, entities=entities, digest=digest)


def fetch_dg_vocabulary(
    schema_source: str, entities_source: str, token: str | None = None, timeout: float = 10.0
) -> DgVocabulary:
    """dg's rule schema and entity list, each read from a path or an ``http(s)://`` URL, checked
    against each other. Raises ``DgVocabularyUnavailable`` when either cannot be read or they
    disagree; never returns a partial vocabulary."""
    return vocabulary_of(
        _read(schema_source, token, timeout), _read(entities_source, token, timeout), schema_source, entities_source
    )
