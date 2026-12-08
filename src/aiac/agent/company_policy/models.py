"""The Split and its rules: the structured output of the split's LLM pass."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

TEXT = ("The exact clause of the policy that states this rule: a verbatim substring of the policy, "
        "as short as still makes sense on its own.")
KIND = ("grant: the sentence lets people with its roles do something (\"may\", \"can\"); restrict: it limits "
        "something to people with its roles (\"only\", \"used by ... only\"); unclear: it plainly does neither, "
        "or reads both ways. Never guess: give unclear.")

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


class DataRule(BaseModel):
    text: str = Field(description=TEXT)
    dg_rules: list[str] = Field(description="The ids of the data governance catalogue rules that express it.")


class Split(BaseModel):
    role_rules: list[RoleRule] = Field(default_factory=list)
    data_rules: list[DataRule] = Field(default_factory=list)
    unmatched: list[str] = Field(
        default_factory=list, description="Sentences no role rule or data rule can express, verbatim."
    )


class Quote(BaseModel):
    """The quote's retry's structured output: one rule's clause of the policy."""

    text: str = Field(description=TEXT)
