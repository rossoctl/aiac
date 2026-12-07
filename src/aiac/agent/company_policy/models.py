"""The Split and its rules: the structured output of the split's LLM pass."""

from __future__ import annotations

from pydantic import BaseModel, Field
from pydantic.json_schema import SkipJsonSchema

TEXT = ("The exact clause of the policy that states this rule: a verbatim substring of the policy, "
        "as short as still makes sense on its own.")
# Set by aiac, never by the model, so it is left out of the structured output's schema.
WHOLE_SENTENCE = ("True when the model's text was not a verbatim substring of the policy and aiac quoted "
                  "the whole sentence it comes from instead.")


class RoleRule(BaseModel):
    text: str = Field(description=TEXT)
    whole_sentence: SkipJsonSchema[bool] = Field(default=False, description=WHOLE_SENTENCE)
    operations: list[str] = Field(
        default_factory=list,
        description="The operations it covers, by their exact catalogue names; empty: every operation.",
    )
    agents: list[str] = Field(
        default_factory=list,
        description="The agents it covers, by their exact names; empty: every agent.",
    )
    roles: list[str] = Field(description="The realm roles, any one of which a person must hold.")


class DataRule(BaseModel):
    text: str = Field(description=TEXT)
    whole_sentence: SkipJsonSchema[bool] = Field(default=False, description=WHOLE_SENTENCE)
    dg_rules: list[str] = Field(description="The ids of the data governance catalogue rules that express it.")


class Split(BaseModel):
    role_rules: list[RoleRule] = Field(default_factory=list)
    data_rules: list[DataRule] = Field(default_factory=list)
    unmatched: list[str] = Field(
        default_factory=list, description="Sentences no role rule or data rule can express, verbatim."
    )
