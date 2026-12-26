"""Score saved predictions against a reviewed plan, without a provider or CLI."""

import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from itertools import combinations
from pathlib import Path
from statistics import fmean
from typing import Annotated, Literal, Self

from pydantic import (
    ConfigDict,
    Field,
    FiniteFloat,
    NonNegativeInt,
    PositiveInt,
    ValidationError,
    model_validator,
)

from .catalog import Catalog, Text
from .evaluation import (
    Answer,
    Assessment,
    DatasetError,
    FamilyID,
    Record,
    Revision,
    Split,
    assess_dataset,
)

type Slot = tuple[str, int]
type Method = Literal["direct", "grounded"]
type Outcome = Literal[
    "answered",
    "abstained",
    "no_candidates",
    "validation_failure",
    "provider_failure",
    "retrieval_failure",
]


class Recommendations(Record):
    # All roles share a single ordering. Keep invalid IDs in their original positions.
    ranked: tuple[int, ...] = Field(min_length=1)
    coexisting: tuple[int, ...] = ()

    @model_validator(mode="after")
    def check_roles(self) -> Self:
        if self.ranked[0] in self.coexisting or not set(self.coexisting).issubset(
            self.ranked
        ):
            raise ValueError("Coexisting IDs must be secondary recommendations")
        return self


class Attempt(Record):
    outcome: Outcome
    latency_ms: NonNegativeInt
    input_tokens: NonNegativeInt | None
    output_tokens: NonNegativeInt | None
    estimated_usd: Decimal = Field(ge=0)


class EmbeddingUsage(Record):
    requests: NonNegativeInt
    tokens: NonNegativeInt
    estimated_usd: Decimal = Field(ge=0)
    latency_ms: NonNegativeInt


class EmbeddingRun(EmbeddingUsage):
    settings: dict[Text, str | int | None]
    catalog_sha256: Revision
    checksums: dict[Text, Revision]


class Collection(Record):
    pricing_date: date
    input_usd_per_million: Decimal = Field(gt=0)
    output_usd_per_million: Decimal = Field(gt=0)
    max_usd: Decimal = Field(gt=0)
    max_requests: PositiveInt
    max_input_tokens: PositiveInt
    max_output_tokens: PositiveInt
    max_seconds: PositiveInt
    timeout_seconds: PositiveInt
    retries: NonNegativeInt
    requests: NonNegativeInt
    estimated_usd: Decimal = Field(ge=0)
    elapsed_ms: NonNegativeInt
    stop_reason: Literal[
        "complete",
        "budget",
        "requests",
        "duration",
        "tokens",
        "provider_error",
        "embedding_limit",
    ]
    embedding: EmbeddingRun | None = None


class Prediction(Record):
    case_id: Annotated[str, Field(pattern=r"^[0-9]{3}-[ab]$")]
    repetition: PositiveInt
    outcome: Outcome
    candidates: tuple[int, ...] | None = None
    raw: Recommendations | None = None
    final: Recommendations | None = None
    attempts: tuple[Attempt, ...] = ()
    embedding: EmbeddingUsage | None = None

    @model_validator(mode="after")
    def check_outcome(self) -> Self:
        if (self.outcome == "answered") != (self.final is not None):
            raise ValueError("Only answers have final recommendations")
        if self.outcome == "answered" and self.raw is None:
            raise ValueError("An answer requires raw proposals")
        if self.raw and self.outcome not in ("answered", "validation_failure"):
            raise ValueError("Do not report a rejected proposal as an abstention")
        return self


class PlannedFamily(Record):
    model_config = ConfigDict(frozen=True)

    family_id: FamilyID
    revision: Revision


class Run(Record):
    format_version: Literal[1]
    scoring_version: Literal[1]
    dataset_version: Literal["v1"]
    catalog_version: Literal["5.1"]
    split: Split
    families: tuple[PlannedFamily, ...] = Field(min_length=1)
    repetitions: PositiveInt = Field(le=100)
    method: Method
    model: Text
    settings: dict[Text, str | int | FiniteFloat | bool | None]
    answer_format: Literal["ids-v1", "explained-v1"] = "ids-v1"
    prompt_version: Text
    retrieval_version: Text | None
    predictions: tuple[Prediction, ...]
    collection: Collection | None = None

    @classmethod
    def read(cls, path: Path) -> Self:
        try:
            return cls.model_validate_json(path.read_bytes())
        except OSError as exc:
            raise DatasetError("Cannot read saved run.") from exc
        except ValidationError as exc:
            raise DatasetError("Invalid saved run metadata or prediction.") from exc

    def index(self, case_ids: set[str]) -> dict[Slot, Prediction]:
        grounded = self.method == "grounded"
        if grounded != (self.retrieval_version is not None):
            raise DatasetError("Retrieval version does not match method.")
        slots = {}
        for prediction in self.predictions:
            slot = prediction.case_id, prediction.repetition
            if slot in slots:
                raise DatasetError("Duplicate prediction slot.")
            if (
                prediction.case_id not in case_ids
                or prediction.repetition > self.repetitions
            ):
                raise DatasetError(
                    "Prediction outside the planned cases or repetitions."
                )
            failed = prediction.outcome == "retrieval_failure"
            if failed and not grounded:
                raise DatasetError("Direct runs cannot have retrieval failures.")
            needs_candidates = grounded and not failed
            if needs_candidates != (prediction.candidates is not None):
                raise DatasetError("Candidate data does not match method or outcome.")
            if prediction.outcome == "no_candidates" and prediction.candidates != ():
                raise DatasetError("Empty retrieval requires an empty candidate list.")
            if (
                self.answer_format == "explained-v1"
                and prediction.candidates == ()
                and prediction.outcome != "no_candidates"
            ):
                raise DatasetError("Empty retrieval cannot count as a decision.")
            slots[slot] = prediction
        return slots


@dataclass
class Metric:
    """Average within each family first. Unavailable comparisons have no value."""

    samples: dict[str, list[float]] = field(default_factory=lambda: defaultdict(list))
    planned: int = 0

    def add(self, family: str, value: float | None) -> None:
        self.planned += 1
        if value is not None:
            self.samples[family].append(value)

    def compare(
        self, family: str, left: int | str | None, right: int | str | None
    ) -> None:
        self.add(family, None if left is None or right is None else left == right)

    def report(self) -> dict[str, float | None]:
        values = [fmean(items) for items in self.samples.values()]
        return {
            "value": fmean(values) if values else None,
            "families": len(values),
            "observations": sum(map(len, self.samples.values())),
            "planned": self.planned,
        }


def coverage(key: Answer, ids: Iterable[int]) -> float:
    found = set(ids)
    primary = bool(found.intersection(key.primary))
    return (primary + len(found.intersection(key.coexisting))) / (
        1 + len(key.coexisting)
    )


def _validity(
    counts: Counter[str],
    choices: Recommendations | None,
    candidates: tuple[int, ...] | None,
    catalog: Catalog,
) -> None:
    if choices is None:
        return
    for number in choices.ranked:
        counts["ids"] += 1
        entry = catalog.entries.get(number)
        if entry is None:
            counts["missing"] += 1
        elif entry.eligibility == "excluded":
            counts["excluded"] += 1
        elif candidates is not None and number not in candidates:
            counts["outside_candidates"] += 1
        else:
            continue
        counts["invalid"] += 1


def _score_answer(
    metrics: dict[str, Metric],
    key: Answer,
    choices: Recommendations | None,
    abstained: bool,
    candidates: tuple[int, ...] | None,
) -> bool:
    fid = key.family_id
    if key.abstain:
        metrics["appropriate_abstention"].add(fid, abstained)
        return abstained

    ranked = choices.ranked if choices else ()
    primary = ranked[0] if ranked else None
    distinct = list(dict.fromkeys(ranked))
    reciprocal = next(
        (1 / i for i, number in enumerate(ranked, 1) if number in key.primary), 0.0
    )
    metrics["unnecessary_abstention"].add(fid, abstained)
    metrics["top_1"].add(fid, primary in key.primary)
    metrics["mrr"].add(fid, reciprocal)
    metrics["recall_at_3"].add(fid, coverage(key, distinct[:3]))
    metrics["recall_at_5"].add(fid, coverage(key, distinct[:5]))
    metrics["too_broad"].add(fid, primary in key.too_broad)
    metrics["too_specific"].add(fid, primary in key.too_specific)
    if candidates is not None:
        metrics["candidate_recall"].add(fid, coverage(key, candidates))
    if key.coexisting:
        identified = set(choices.coexisting if choices else ())
        metrics["coexisting_recall"].add(
            fid, len(identified.intersection(key.coexisting)) / len(key.coexisting)
        )
    return primary in key.primary


def _summarize(
    families: list[Assessment],
    run: Run,
    slots: dict[Slot, Prediction],
    catalog: Catalog,
) -> tuple[dict[str, object], dict[Slot, bool], bool | None]:
    metrics = {
        name: Metric()
        for name in (
            "top_1",
            "recall_at_3",
            "recall_at_5",
            "mrr",
            "candidate_recall",
            "coexisting_recall",
            "too_broad",
            "too_specific",
            "appropriate_abstention",
            "unnecessary_abstention",
            "repeat_agreement",
            "paraphrase_agreement",
        )
    }
    outcomes = Counter(
        answered=0,
        abstained=0,
        no_candidates=0,
        missing=0,
        validation_failure=0,
        provider_failure=0,
        retrieval_failure=0,
    )
    validity = {
        stage: Counter(ids=0, missing=0, excluded=0, outside_candidates=0, invalid=0)
        for stage in ("raw", "final")
    }
    successes = {}
    grounded = run.method == "grounded"
    for family in families:
        key = family.key
        fid = key.family_id
        originals: dict[int, int | str | None] = {}
        for case_id in family.case.wordings:
            decisions: list[int | str | None] = []
            for repetition in range(1, run.repetitions + 1):
                slot = case_id, repetition
                prediction = slots.get(slot)
                outcome = prediction.outcome if prediction else "missing"
                outcomes[outcome] += 1
                choices = None
                if prediction:
                    _validity(
                        validity["raw"], prediction.raw, prediction.candidates, catalog
                    )
                    _validity(
                        validity["final"],
                        prediction.final,
                        prediction.candidates,
                        catalog,
                    )
                    if outcome == "answered":
                        choices = prediction.final if grounded else prediction.raw
                abstained = outcome == "abstained"
                candidates = prediction.candidates if prediction else None
                successes[slot] = _score_answer(
                    metrics,
                    key,
                    choices,
                    abstained,
                    (candidates or ()) if grounded else None,
                )
                primary = choices.ranked[0] if choices else None
                decision = "abstain" if abstained else primary
                decisions.append(decision)
                if case_id.endswith("-a"):
                    originals[repetition] = decision
                else:
                    metrics["paraphrase_agreement"].compare(
                        fid, originals[repetition], decision
                    )
            for left, right in combinations(decisions, 2):
                metrics["repeat_agreement"].compare(fid, left, right)
    report: dict[str, object] = {
        "families": len(families),
        "slots": len(successes),
        "outcomes": outcomes,
        "metrics": {name: metric.report() for name, metric in metrics.items()},
        "mapping_validity": {
            stage: {
                **counts,
                "invalid_rate": counts["invalid"] / counts["ids"]
                if counts["ids"]
                else None,
            }
            for stage, counts in validity.items()
        },
    }
    final = validity["final"]
    integrity = final["invalid"] == 0 if grounded and final["ids"] else None
    return report, successes, integrity


def _paired(direct: dict[Slot, bool], grounded: dict[Slot, bool]) -> dict[str, object]:
    counts = Counter(wins=0, losses=0, ties=0)
    metrics = {name: Metric() for name in counts}
    for slot, correct in grounded.items():
        outcome = "ties" if correct == direct[slot] else "wins" if correct else "losses"
        counts[outcome] += 1
        for name, metric in metrics.items():
            metric.add(slot[0][:3], name == outcome)
    return {
        "slots": counts,
        "rates": {name: metric.report() for name, metric in metrics.items()},
    }


def score_runs(
    directory: Path, catalog: Catalog, run: Run, compare: Run | None = None
) -> dict[str, object]:
    """Derive the full slot grid from the plan, never from observed predictions."""
    runs = [run]
    if compare is not None:
        if (
            run.method == compare.method
            or run.answer_format != compare.answer_format
            or run.model != compare.model
            or json.dumps(run.settings, sort_keys=True)
            != json.dumps(compare.settings, sort_keys=True)
            or run.split != compare.split
            or run.repetitions != compare.repetitions
            or set(run.families) != set(compare.families)
            or len(run.families) != len(compare.families)
        ):
            raise DatasetError("Incompatible run plans, methods or reasoning settings.")
        runs.append(compare)
    _, assessments = assess_dataset(directory, catalog)
    available = {
        item.case.family_id: item
        for item in assessments
        if item.case.split == run.split
    }
    groups: dict[str, list[Assessment]] = {"clean": [], "overlap": []}
    case_ids: set[str] = set()
    for planned in run.families:
        family = available.pop(planned.family_id, None)
        if family is None:
            raise DatasetError("Unknown, duplicate or wrong-split family.")
        if family.status != "approved" or planned.revision != family.revision:
            raise DatasetError(
                f"{planned.family_id}: requires a current approved revision."
            )
        groups["clean" if family.eligible else "overlap"].append(family)
        case_ids.update(family.case.wordings)
    indexes = {item.method: item.index(case_ids) for item in runs}
    result: dict[str, object] = {
        "runs": [item.model_dump(mode="json", exclude={"predictions"}) for item in runs]
    }
    checks = []
    for group, families in groups.items():
        section: dict[str, object] = {
            "case_ids": [cid for family in families for cid in family.case.wordings]
        }
        successes = {}
        for item in runs:
            summary, successes[item.method], valid = _summarize(
                families, item, indexes[item.method], catalog
            )
            section[item.method] = summary
            if valid is not None:
                checks.append(valid)
        if compare is not None:
            section["grounded_vs_direct"] = _paired(
                successes["direct"], successes["grounded"]
            )
        result[group] = section
    result["integrity_passed"] = all(checks) if checks else None
    return result
