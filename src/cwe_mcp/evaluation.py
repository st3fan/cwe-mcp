"""Offline checks for the versioned, independently reviewed evaluation set."""

import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PositiveInt,
    ValidationError,
    model_validator,
)

from .catalog import Catalog, Text, Weakness
from .index import fields

type Split = Literal["development", "held_out"]
type Challenge = Literal[
    "single", "cause", "alternatives", "coexisting", "insufficient"
]
type FamilyID = Annotated[str, Field(pattern=r"^[0-9]{3}$")]
type Revision = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type ReviewStatus = Literal["unreviewed", "stale", "approved", "disputed"]
_BATCH = Counter(single=4, cause=2, alternatives=1, coexisting=1, insufficient=2)


class DatasetError(Exception):
    """A validation error that does not echo input text."""


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Metadata(Record):
    version: Literal["v1"]
    catalog: Literal["5.1"]
    provenance: Literal[
        "Original synthetic reports and draft labels created with Amp for cwe-mcp"
    ]
    license: Literal["Apache-2.0"]


class Case(Record):
    family_id: FamilyID
    description: Text
    context: Text | None = None
    paraphrase: Text | None = None

    @property
    def split(self) -> Split:
        return "development" if self.family_id <= "060" else "held_out"

    @property
    def wordings(self) -> dict[str, str]:
        texts = {f"{self.family_id}-a": self.description}
        if self.paraphrase:
            texts[f"{self.family_id}-b"] = self.paraphrase
        return texts

    @property
    def retrieval_inputs(self) -> dict[str, str]:
        if not self.context:
            return self.wordings
        return {cid: f"{text}\n{self.context}" for cid, text in self.wordings.items()}


class Review(Record):
    reviewer: Text
    decision: Literal["approved", "disputed"]
    revision: Revision


class Answer(Record):
    family_id: FamilyID
    challenge: Challenge
    primary: tuple[PositiveInt, ...]
    coexisting: tuple[PositiveInt, ...]
    too_broad: tuple[PositiveInt, ...]
    too_specific: tuple[PositiveInt, ...]
    abstain: bool
    rationale: Text
    mapping_notes: dict[str, Text]
    review: Review | None

    @model_validator(mode="after")
    def check_roles(self) -> Self:
        ids = self.primary + self.coexisting + self.too_broad + self.too_specific
        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate or conflicting roles")
        if self.abstain != (self.challenge == "insufficient") or self.abstain != (
            not self.primary
        ):
            raise ValueError("Inconsistent abstention")
        if self.challenge != "coexisting" and (len(self.primary) > 1) != (
            self.challenge == "alternatives"
        ):
            raise ValueError("Inconsistent alternatives")
        if bool(self.coexisting) != (self.challenge == "coexisting"):
            raise ValueError("Inconsistent coexisting weaknesses")
        return self

    def check_mappings(self, catalog: Catalog) -> None:
        expected = self.primary + self.coexisting
        conditional = set()
        for number in expected + self.too_broad + self.too_specific:
            entry = catalog.entries.get(number)
            if not isinstance(entry, Weakness):
                raise DatasetError(f"{self.family_id}: unknown weakness CWE-{number}.")
            if number in expected:
                if entry.eligibility == "excluded":
                    raise DatasetError(
                        f"{self.family_id}: excluded mapping CWE-{number}."
                    )
                if entry.eligibility == "review_required":
                    conditional.add(str(number))
        if self.mapping_notes.keys() != conditional:
            raise DatasetError(
                f"{self.family_id}: expected mapping notes for {sorted(conditional)}."
            )


def _read[T: Record](path: Path, schema: type[T]) -> list[T]:
    rows = []
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise DatasetError(f"Cannot read {path.name}.") from exc
    lines = data.splitlines() if path.suffix == ".jsonl" else [data]
    for index, line in enumerate(lines, 1):
        try:
            rows.append(schema.model_validate_json(line))
        except ValidationError as exc:
            location = exc.errors()[0]["loc"]
            field = (
                location[0]
                if location and location[0] in schema.model_fields
                else "record"
            )
            raise DatasetError(f"{path.name}:{index}: invalid {field}.") from exc
    return rows


def _words(text: str) -> tuple[str, ...]:
    return tuple(re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", text).casefold()))


def load_dataset(directory: Path) -> tuple[Metadata, list[tuple[Case, Answer]]]:
    """Check the v1 layout and balance without requiring a catalog download."""
    (metadata,) = _read(directory / "dataset.json", Metadata)
    answers = _read(directory / "answers.jsonl", Answer)
    if len(answers) != 100:
        raise DatasetError("Expected 100 answers.")
    families = []
    variants: dict[Split, list[Challenge]] = {"development": [], "held_out": []}
    seen: set[tuple[Split, tuple[str, ...]]] = set()
    for start in range(0, 100, 10):
        path = directory / "batches" / f"{start // 10 + 1:02}.jsonl"
        cases = _read(path, Case)
        keys = answers[start : start + 10]
        if len(cases) != 10 or Counter(key.challenge for key in keys) != _BATCH:
            raise DatasetError(f"{path.name}: expected a balanced batch of ten cases.")
        for number, (case, key) in enumerate(zip(cases, keys, strict=True), start + 1):
            if not case.family_id == key.family_id == f"{number:03}":
                raise DatasetError(
                    f"{path.name}: expected case and answer {number:03}."
                )
            for text in (case.description, case.context, case.paraphrase):
                if text is None:
                    continue
                if not _words(text) or re.search(
                    r"\bCWE[\s_-]*\d+", text, re.IGNORECASE
                ):
                    raise DatasetError(f"{case.family_id}: empty text or CWE label.")
            for wording in case.wordings.values():
                identity = (case.split, _words(wording))
                if identity in seen:
                    raise DatasetError(
                        f"{case.family_id}: duplicate wording within split."
                    )
                seen.add(identity)
            if case.paraphrase:
                variants[case.split].append(key.challenge)
            families.append((case, key))
    for split, challenges in variants.items():
        if (
            len(challenges) != (15 if split == "development" else 10)
            or set(challenges) != _BATCH.keys()
        ):
            raise DatasetError(f"{split}: wrong paraphrase count or coverage.")
    return metadata, families


def _catalog_text(catalog: Catalog) -> Iterator[tuple[str, str]]:
    for entry in catalog.entries.values():
        source = f"CWE-{entry.id}"
        parts = fields(entry)
        yield f"{source}:index:row", "\n".join(parts)
        for position, field_text in enumerate(parts, 1):
            yield f"{source}:index:{position}", field_text
        if not isinstance(entry, Weakness):
            continue
        yield f"{source}:description", entry.description
        if entry.extended_description:
            yield f"{source}:extended", entry.extended_description
        for i, observed in enumerate(entry.observed_examples, 1):
            yield f"{source}:observed:{i}", observed.description
        for i, example in enumerate(entry.demonstrative_examples, 1):
            label = f"{source}:demonstrative:{i}"
            yield label, " ".join(part.text for part in example.parts)
            for part in example.parts:
                yield label, part.text


def _sequences(text: str) -> Iterator[tuple[str, ...]]:
    words = _words(text)
    if len(words) < 8:
        yield words
    for start in range(len(words) - 7):
        yield words[start : start + 8]


def find_overlaps(cases: list[Case], catalog: Catalog) -> dict[str, set[str]]:
    """Index the smaller corpus. A hit on either wording flags the entire family."""
    index: dict[tuple[str, ...], set[tuple[Split, str, str]]] = defaultdict(set)
    hits = {case.family_id: set[str]() for case in cases}
    for case in cases:
        inputs = list(case.wordings.items())
        if case.context:
            inputs.append((f"{case.family_id}-context", case.context))
            inputs.extend(case.retrieval_inputs.items())
        for case_id, text in inputs:
            for sequence in _sequences(text):
                matches = index[sequence]
                for split, family_id, other_id in matches:
                    if split != case.split:
                        hits[family_id].add(case_id)
                        hits[case.family_id].add(other_id)
                matches.add((case.split, case.family_id, case_id))
    for source, text in _catalog_text(catalog):
        for sequence in _sequences(text):
            for _, family_id, _ in index.get(sequence, ()):
                hits[family_id].add(source)
    return hits


@dataclass(frozen=True)
class Assessment:
    case: Case
    key: Answer
    revision: str
    status: ReviewStatus
    overlaps: list[str]

    @property
    def eligible(self) -> bool:
        return self.status == "approved" and not self.overlaps


def assess_dataset(
    directory: Path, catalog: Catalog
) -> tuple[Metadata, list[Assessment]]:
    metadata, families = load_dataset(directory)
    hits = find_overlaps([case for case, _ in families], catalog)
    assessments = []
    for case, key in families:
        key.check_mappings(catalog)
        sources = sorted(hits[case.family_id])
        content = [
            metadata.model_dump(),
            case.model_dump(),
            key.model_dump(exclude={"review"}),
            sources,
        ]
        revision = hashlib.sha256(
            json.dumps(content, sort_keys=True).encode()
        ).hexdigest()
        status: ReviewStatus
        if key.review is None:
            status = "unreviewed"
        elif key.review.revision != revision:
            status = "stale"
        else:
            status = key.review.decision
        assessments.append(Assessment(case, key, revision, status, sources))
    return metadata, assessments


def check_dataset(directory: Path, catalog: Catalog) -> dict[str, object]:
    metadata, assessments = assess_dataset(directory, catalog)
    counts: dict[Split, dict[str, Counter[str]]] = {"development": {}, "held_out": {}}
    results = {}
    for assessment in assessments:
        case = assessment.case
        results[case.family_id] = {
            "revision": assessment.revision,
            "status": assessment.status,
            "overlaps": assessment.overlaps,
            "eligible": assessment.eligible,
        }
        for group in (assessment.key.challenge, "total"):
            row = counts[case.split].setdefault(group, Counter())
            row["families"] += 1
            row["with_context"] += case.context is not None
            row["paraphrases"] += int(case.paraphrase is not None)
            row[assessment.status] += 1
            row["overlap"] += bool(assessment.overlaps)
            row["eligible"] += assessment.eligible
            row["excluded"] += not assessment.eligible
    return {"dataset": metadata.model_dump(), "counts": counts, "families": results}
