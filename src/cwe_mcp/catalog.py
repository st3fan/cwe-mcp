"""CWE records and mapping policy, independent of storage and retrieval."""

import re
from datetime import date
from typing import Annotated, Literal, Self

from pydantic import BaseModel, Field, PositiveInt, model_validator

type Text = Annotated[str, Field(pattern=r"\S")]
type Eligibility = Literal["eligible", "review_required", "excluded"]


def parse_identifier(identifier: str) -> int:
    match = re.fullmatch(r"(?:CWE-)?([1-9][0-9]{0,9})", identifier, re.IGNORECASE)
    if not match:
        raise ValueError("Expected a CWE identifier such as CWE-79 or 79.")
    return int(match[1])


class Suggestion(BaseModel):
    cwe_id: PositiveInt
    comment: str


class MappingNotes(BaseModel):
    usage: Literal["Allowed", "Allowed-with-Review", "Discouraged", "Prohibited"]
    rationale: Text
    comments: Text
    reasons: tuple[Text, ...] = Field(min_length=1)
    suggestions: tuple[Suggestion, ...]


class Relationship(BaseModel):
    """An outgoing edge, interpreted in the specified taxonomy view."""

    nature: Literal[
        "ChildOf",
        "ParentOf",
        "StartsWith",
        "CanFollow",
        "CanPrecede",
        "RequiredBy",
        "Requires",
        "CanAlsoBe",
        "PeerOf",
        "Overlaps",
        "HasMember",
    ]
    target_id: PositiveInt
    view_id: PositiveInt
    ordinal: Literal["Primary"] | None
    chain_id: PositiveInt | None
    dimensions: tuple[tuple[str, str], ...]


class Citation(BaseModel):
    reference_id: Text
    section: str | None


class ExternalReference(BaseModel):
    title: Text
    authors: tuple[str, ...]
    url: str | None
    alternate_url: str | None
    publication: str | None
    publisher: str | None
    year: str | None
    edition: str | None


class AlternateTerm(BaseModel):
    term: Text
    description: str | None
    roles: tuple[str, ...]


class Platform(BaseModel):
    kind: Literal["Language", "Technology", "Operating_System", "Architecture"]
    name: str | None
    platform_class: str | None
    prevalence: Text
    note: str | None


class ExamplePart(BaseModel):
    kind: Literal["Title_Text", "Intro_Text", "Body_Text", "Example_Code"]
    text: str
    language: str | None
    nature: str | None


class DemonstrativeExample(BaseModel):
    example_id: str | None
    parts: tuple[ExamplePart, ...] = Field(min_length=1)


class ObservedExample(BaseModel):
    reference: Text
    description: Text
    link: Text
    rationales: tuple[str, ...]


class Mitigation(BaseModel):
    mitigation_id: str | None
    phases: tuple[str, ...]
    custom_phases: tuple[tuple[str, str], ...]
    strategy: str | None
    description: Text
    effectiveness: str | None
    effectiveness_notes: str | None


class Entry(BaseModel):
    id: PositiveInt
    name: Text
    status: Literal["Deprecated", "Draft", "Incomplete", "Obsolete", "Stable", "Usable"]
    mapping: MappingNotes
    relationships: tuple[Relationship, ...]
    references: tuple[Citation, ...]

    @property
    def eligibility(self) -> Eligibility:
        """Only weaknesses may be mapped. Review still needs case-specific evidence."""
        if not isinstance(self, Weakness) or self.status in {"Deprecated", "Obsolete"}:
            return "excluded"
        match self.mapping.usage:
            case "Allowed":
                return "eligible"
            case "Allowed-with-Review":
                return "review_required"
            case "Discouraged" | "Prohibited":
                return "excluded"


class Weakness(Entry):
    kind: Literal["weakness"] = "weakness"
    abstraction: Literal["Pillar", "Class", "Base", "Variant", "Compound"]
    structure: Literal["Simple", "Composite", "Chain"]
    description: Text
    extended_description: str | None
    alternate_terms: tuple[AlternateTerm, ...]
    platforms: tuple[Platform, ...]
    demonstrative_examples: tuple[DemonstrativeExample, ...]
    observed_examples: tuple[ObservedExample, ...]
    mitigations: tuple[Mitigation, ...]


class Grouping(Entry):
    kind: Literal["grouping"] = "grouping"
    summary: Text


class View(Entry):
    kind: Literal["view"] = "view"
    view_type: Literal["Graph", "Implicit", "Explicit"]
    objective: Text
    filter: str | None


type CatalogEntry = Annotated[Weakness | Grouping | View, Field(discriminator="kind")]


class CatalogLookup(BaseModel):
    version: str
    url: str
    eligibility: Eligibility
    record: CatalogEntry
    external_references: dict[str, ExternalReference]


class Catalog(BaseModel):
    version: Literal["5.1"]
    release_date: date
    entries: dict[PositiveInt, CatalogEntry] = Field(min_length=1)
    external_references: dict[Text, ExternalReference]

    def lookup(self, cwe_id: int) -> CatalogLookup | None:
        record = self.entries.get(cwe_id)
        if record is None:
            return None
        return CatalogLookup(
            version=self.version,
            url=f"https://cwe.mitre.org/data/definitions/{record.id}.html",
            eligibility=record.eligibility,
            record=record,
            external_references={
                r.reference_id: self.external_references[r.reference_id]
                for r in record.references
            },
        )

    @model_validator(mode="after")
    def validate_links(self) -> Self:
        # The source contains forward references, so resolve links only after indexing.
        for key, entry in self.entries.items():
            if key != entry.id:
                raise ValueError(f"Mismatched catalog key for CWE-{entry.id}")
            container = entry.kind in {"grouping", "view"}
            for edge in entry.relationships:
                if (edge.nature == "HasMember") != container:
                    raise ValueError(
                        f"Invalid {edge.nature} relationship for CWE-{key}"
                    )
                target = self.entries.get(edge.target_id)
                if target is None or (not container and target.kind != "weakness"):
                    raise ValueError(f"Invalid target {edge.target_id} for CWE-{key}")
                view = self.entries.get(edge.view_id)
                if view is None or view.kind != "view":
                    raise ValueError(f"Invalid view {edge.view_id} for CWE-{key}")
                if edge.chain_id is not None:
                    chain = self.entries.get(edge.chain_id)
                    if not isinstance(chain, Weakness) or chain.structure != "Chain":
                        raise ValueError(f"Invalid chain {edge.chain_id} for CWE-{key}")
            for suggestion in entry.mapping.suggestions:
                candidate = self.entries.get(suggestion.cwe_id)
                if candidate is None or candidate.kind != "weakness":
                    raise ValueError(
                        f"Invalid suggestion {suggestion.cwe_id} for CWE-{key}"
                    )
            for citation in entry.references:
                if citation.reference_id not in self.external_references:
                    raise ValueError(
                        f"Unknown reference {citation.reference_id} for CWE-{key}"
                    )
        return self
