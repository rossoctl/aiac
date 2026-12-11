"""The Split and its rules: the structured output of the split's LLM pass."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

TEXT = (
    "The exact clause of the policy that states this rule: a verbatim substring of the policy, "
    "as short as still makes sense on its own."
)
KIND = (
    'grant: the sentence lets people with its roles do something ("may", "can"); restrict: it limits '
    'something to people with its roles ("only", "used by ... only"); unclear: it plainly does neither, '
    "or reads both ways. Never guess: give unclear."
)

# The kinds a role rule can be enforced as; any other answer is ``unclear`` and the rule is refused.
KINDS = ("grant", "restrict")
Kind = Literal["grant", "restrict", "unclear"]


class RoleRule(BaseModel):
    text: str = Field(description=TEXT)
    kind: Kind = Field(default="unclear", description=KIND)
    operations: list[str] = Field(
        default_factory=list,
        description="The operations it covers, by their exact catalogue names; empty: every operation.",
    )
    agents: list[str] = Field(
        default_factory=list,
        description="The agents it covers, by their exact names; empty: every agent.",
    )
    roles: list[str] = Field(description="The realm roles it grants to or restricts to.")

    @field_validator("kind", mode="before")
    @classmethod
    def _known_kind(cls, value: object) -> str:
        """Only a kind the model plainly gave is kept; anything else (missing, misspelt, another
        word) is ``unclear``, which the split refuses, never guesses."""
        return value if value in KINDS else "unclear"


SOURCE_TEXT = (
    "The whole sentence of the policy this data rule comes from, copied character for character with its "
    "final punctuation: a verbatim substring of the policy. Several data rules may quote one sentence."
)


class DataRule(BaseModel):
    """One data rule as the split's LLM fills it: the values of dg's rule template, from one sentence.
    Each list means any of its values. A field the sentence does not constrain stays empty."""

    text: str = Field(description=SOURCE_TEXT)
    regulatory_tags: list[str] = Field(
        default_factory=list,
        description=(
            "The data by regulatory tag (data_items[0].regulatory_tags), for a sentence naming a kind of data a tag "
            "means: personal data PII, health data PHI, card data PCI, credentials CREDENTIALS."
        ),
    )
    entity_types: list[str] = Field(
        default_factory=list,
        description=(
            "The data by entity type code (data_items[0].list_of_entities), for a sentence naming particular "
            "items (email addresses EMAIL, social security numbers SSN)."
        ),
    )
    entity_category: str = Field(
        default="",
        description=(
            "The data by one entity category (data_items[0].entities[0].category), for a sentence naming a "
            "category (contact details person.contact, bank details finance.banking)."
        ),
    )
    classification_levels: list[str] = Field(
        default_factory=list,
        description=(
            "The data by document classification level (data_items[0].classification_level); each level becomes "
            "a rule of its own."
        ),
    )
    transformations: list[str] = Field(
        default_factory=list,
        description=(
            "The states of the data the rule covers (data_lineage.transformations): RAW for a sentence that "
            'exempts masked data ("unless it is masked"); empty otherwise.'
        ),
    )
    destination_types: list[str] = Field(
        default_factory=list,
        description=(
            "The destination by type (data_destinations[0].data_destination_types): github, slack, external_llm ..."
        ),
    )
    destination_categories: list[str] = Field(
        default_factory=list,
        description=(
            "The destination by category (data_destinations[0].data_destination_categories): internal, external, "
            "public ... A verb of sending out with no place named (posts, shares, sends out, leaks) is external and "
            "public; publishes is public."
        ),
    )
    destination_trust_level: str = Field(
        default="",
        description=("The destination by one trust level (data_destinations[0].data_destination_trust_level)."),
    )
    destination_trust_level_category: str = Field(
        default="",
        description=(
            "The destination by its trust, TRUSTED or UNTRUSTED "
            "(data_destinations[0].data_destination_trust_level_category)."
        ),
    )
    event_type: str = Field(
        default="",
        description=(
            "The event type, only when the rule is a catalogue rule's whole (external_sharing); empty otherwise."
        ),
    )
    unless_roles: list[str] = Field(
        default_factory=list,
        description=(
            'The realm roles of the people the rule does not apply to (unless.accessing_user_roles): "only testers '
            'may ..." gives tester.'
        ),
    )
    unless_agents: list[str] = Field(
        default_factory=list,
        description=("The agents the rule does not apply to (unless.processing_agents), by their exact names."),
    )
    outcome: str = Field(
        description=(
            "What the policy asks for (rule_decision.enforcement_type): block, mask, redact, require_approval or "
            "escalate."
        )
    )


class Unclear(BaseModel):
    """A sentence the split reports rather than enforces, and why."""

    text: str = Field(description="The sentence, or the sentences, copied character for character from the policy.")
    reason: str = Field(
        description="Why it is reported: what it names that no rule field can express, the conflict "
        "it is in, or that it is an instruction rather than a rule."
    )


class Draft(BaseModel):
    """The split's LLM pass's structured output."""

    role_rules: list[RoleRule] = Field(default_factory=list)
    data_rules: list[DataRule] = Field(default_factory=list)
    unclear: list[Unclear] = Field(
        default_factory=list,
        description=(
            "Every sentence that is neither a role rule nor a data rule, and is not one that only permits what is "
            "already allowed: with the reason."
        ),
    )
    already_allowed: list[str] = Field(
        default_factory=list,
        description=(
            "Sentences that only permit what is allowed anyway, and conflict with no other sentence: verbatim. They "
            "make no rule and are not reported."
        ),
    )


class DataRetry(BaseModel):
    """A data sentence's retry: its data rules again, or why it cannot be one."""

    data_rules: list[DataRule] = Field(default_factory=list)
    unclear_reason: str = Field(
        default="", description=("When the sentence cannot be written as dg rules: why, and no data rules.")
    )


class Split(BaseModel):
    """The split: its role rules (aiac), its data rules (dg's rule format with ``source_text`` and
    ``unless``, each checked against dg's schema), the sentences it reports (``unclear``), and the
    rules refused for their names or their kind (``unmatched``)."""

    role_rules: list[RoleRule] = Field(default_factory=list)
    data_rules: list[dict] = Field(default_factory=list)
    unclear: list[Unclear] = Field(default_factory=list)
    unmatched: list[str] = Field(
        default_factory=list, description="Sentences no role rule or data rule can express, verbatim."
    )


class Quote(BaseModel):
    """The quote's retry's structured output: one rule's clause of the policy."""

    text: str = Field(description=TEXT)
