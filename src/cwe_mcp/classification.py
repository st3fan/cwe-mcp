"""Classification inputs, model proposals and catalog-validated answers."""

import re
import unicodedata
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .catalog import Catalog, Text
from .search import MAX_QUERY_BYTES


class Report(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    description: Text = Field(repr=False)
    context: Text | None = Field(default=None, repr=False)

    @property
    def query(self) -> str:
        return (
            self.description
            if self.context is None
            else f"{self.description}\n{self.context}"
        )

    @model_validator(mode="after")
    def check_input(self) -> Self:
        if "\0" in self.query or len(self.query.encode()) > MAX_QUERY_BYTES:
            raise ValueError("Invalid classification input")
        return self


class ClassificationError(Exception):
    """Only fixed diagnostics may cross the transport boundary."""

    def __init__(
        self,
        code: Literal[
            "invalid_output",
            "retrieval_failure",
            "provider_failure",
            "limit_reached",
            "configuration_error",
            "busy",
        ],
    ) -> None:
        super().__init__(code)
        self.code = code


class Choice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    id: int
    role: Literal["primary", "alternative", "coexisting"]
    explanation: str = Field(repr=False)
    review_justification: str | None = Field(repr=False)


class Recommendation(Choice):
    name: str
    url: str


class Answer(BaseModel):
    outcome: Literal["answered"] = "answered"
    catalog_version: str
    ranked: tuple[Recommendation, ...] = Field(min_length=1, max_length=5)


class Abstention(BaseModel):
    outcome: Literal["abstained"] = "abstained"
    catalog_version: str
    missing_evidence: str = Field(repr=False)


class NoCandidates(BaseModel):
    outcome: Literal["no_candidates"] = "no_candidates"
    catalog_version: str


type Result = Answer | Abstention | NoCandidates


def _check_prose(text: str) -> None:
    normalized = unicodedata.normalize("NFKC", text).casefold()
    if (
        not text.strip()
        or len(text) > 1000
        or re.search(
            r"cwe[\W_]*\d|https?:|www\.|\w+\.\w{2,}\b|\]\(|[\x00-\x1f]", normalized
        )
    ):
        raise ClassificationError("invalid_output")


class Proposal(BaseModel):
    """Untrusted structured output. Preserve the proposed order until validation."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    ranked: list[Choice] = Field(max_length=5)
    missing_evidence: str | None = Field(repr=False)

    def check_structure(self) -> None:
        if self.missing_evidence is not None:
            _check_prose(self.missing_evidence)
        if bool(self.ranked) == (self.missing_evidence is not None):
            raise ClassificationError("invalid_output")
        seen = set[int]()
        for position, choice in enumerate(self.ranked):
            if choice.id in seen or (position == 0) != (choice.role == "primary"):
                raise ClassificationError("invalid_output")
            seen.add(choice.id)
            _check_prose(choice.explanation)
            if choice.review_justification is not None:
                _check_prose(choice.review_justification)

    def validate_mapping(
        self, catalog: Catalog, candidates: tuple[int, ...]
    ) -> Answer | Abstention:
        self.check_structure()
        if self.missing_evidence is not None:
            return Abstention(
                catalog_version=catalog.version, missing_evidence=self.missing_evidence
            )
        ranked = []
        for choice in self.ranked:
            lookup = catalog.lookup(choice.id)
            if (
                choice.id not in candidates
                or lookup is None
                or lookup.eligibility == "excluded"
                or (
                    lookup.eligibility == "review_required"
                    and choice.review_justification is None
                )
            ):
                raise ClassificationError("invalid_output")
            ranked.append(
                Recommendation(
                    **choice.model_dump(), name=lookup.record.name, url=lookup.url
                )
            )
        return Answer(catalog_version=catalog.version, ranked=tuple(ranked))
