"""Compare candidate retrieval before reasoning, on clean development families only."""

import asyncio
from collections import Counter
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path
from time import monotonic

from pydantic import Field

from .embeddings import ProviderError, Session, Settings, session
from .evaluation import Answer, DatasetError, assess_dataset
from .index import Collection, Corpus, SearchError
from .scoring import Metric, coverage
from .search import Mode, Query, Results, rank

METHODS: tuple[Mode, ...] = ("keyword", "semantic", "hybrid", "expanded")
CUTOFFS = (5, 10, 20)
CONTROLS = {"unrelated": "Orchid gardening tips", "meaningless": "zxqvtyzz"}


class EvaluationEmbeddings(Settings):
    """Only benchmark runs need a price and a total token allowance."""

    pricing_date: date | None = None
    usd_per_million: Decimal | None = Field(
        default=None, gt=0, max_digits=12, decimal_places=6
    )
    max_usd: Decimal | None = Field(default=None, gt=0, max_digits=12, decimal_places=9)

    def preview(self, requests: int, allowance: int) -> dict[str, object]:
        plan = super().preview(requests, allowance)
        plan["full_plan_usd"] = (
            str(allowance * (1 + self.retries) * self.usd_per_million / 1_000_000)
            if self.usd_per_million
            else None
        )
        return plan

    @property
    def token_limit(self) -> int:
        if not self.pricing_date or not self.usd_per_million or not self.max_usd:
            raise DatasetError(
                "Live embedding evaluation requires dated pricing and max USD."
            )
        return int(self.max_usd * 1_000_000 // self.usd_per_million)

    def cost(self, provider: Session) -> Decimal:
        assert self.usd_per_million
        return (
            (provider.tokens + provider.unreported_tokens)
            * self.usd_per_million
            / 1_000_000
        )


@dataclass
class Observation:
    results: Results | None = None
    latency_ms: float | None = None

    @property
    def outcome(self) -> str:
        if self.results is None:
            return "missing" if self.latency_ms is None else "provider_failure"
        return "hits" if self.results.hits else "empty"

    def ids(self, cutoff: int) -> list[int]:
        return [hit.id for hit in self.results.hits[:cutoff]] if self.results else []

    def diagnostic(self) -> dict[str, object]:
        return {
            "outcome": self.outcome,
            "latency_ms": self.latency_ms,
            "candidates": [
                hit.model_dump(
                    include={"id", "rank", "sources", "channel_ranks", "traversal"}
                )
                for hit in self.results.hits
            ]
            if self.results
            else None,
        }


type Observations = dict[str, Observation]


def summarize(
    keys: dict[str, Answer], observations: Observations, cutoff: int
) -> dict[str, object]:
    metrics = {
        name: Metric()
        for name in (
            "primary_recall",
            "group_coverage",
            "mrr",
            "paraphrase_agreement",
            "latency_ms",
        )
    }
    negatives = {
        kind: Counter(empty=0, spurious=0, provider_failure=0, missing=0)
        for kind in (*CONTROLS, "insufficient")
    }
    outcomes = Counter(hits=0, empty=0, provider_failure=0, missing=0)
    for cid, observation in observations.items():
        outcomes[observation.outcome] += 1
        key = keys.get(cid)
        if key is None or key.abstain:
            counts = negatives["insufficient" if key else cid]
            counts[
                "spurious" if observation.outcome == "hits" else observation.outcome
            ] += 1
        if key is None:
            continue
        fid = key.family_id
        ids = observation.ids(cutoff)
        metrics["latency_ms"].add(fid, observation.latency_ms)
        if not key.abstain:
            reciprocal = next(
                (1 / r for r, i in enumerate(ids, 1) if i in key.primary), 0.0
            )
            metrics["primary_recall"].add(fid, reciprocal > 0)
            metrics["mrr"].add(fid, reciprocal)
            metrics["group_coverage"].add(fid, coverage(key, ids))
        if cid.endswith("-b"):
            original = observations[f"{fid}-a"]
            agreement = None
            if original.results is not None and observation.results is not None:
                agreement = set(original.ids(cutoff)) == set(ids)
            metrics["paraphrase_agreement"].add(fid, agreement)
    return {
        "outcomes": outcomes,
        "controls": negatives,
        **{name: metric.report() for name, metric in metrics.items()},
    }


def expansion_changes(
    keys: dict[str, Answer], hybrid: Observations, expanded: Observations, cutoff: int
) -> dict[str, object]:
    gains, losses = Metric(), Metric()
    changes = {}
    for cid, key in keys.items():
        if key.abstain:
            continue
        before, after = hybrid[cid], expanded[cid]
        if before.results is None or after.results is None:
            gains.add(key.family_id, None)
            losses.add(key.family_id, None)
            continue
        left, right = set(before.ids(cutoff)), set(after.ids(cutoff))
        groups = [set(key.primary), *({i} for i in key.coexisting)]
        gained = sum(bool(group & right) and not group & left for group in groups)
        lost = sum(bool(group & left) and not group & right for group in groups)
        gains.add(key.family_id, gained / len(groups))
        losses.add(key.family_id, lost / len(groups))
        correct = set(key.primary + key.coexisting)
        if (left ^ right) & correct:
            changes[cid] = {
                "added": sorted((right - left) & correct),
                "displaced": sorted((left - right) & correct),
            }
    return {
        "group_gains": gains.report(),
        "group_losses": losses.report(),
        "changes": changes,
    }


async def evaluate(
    dataset: Path, corpus: Corpus, directory: Path, live: bool
) -> dict[str, object]:
    settings = EvaluationEmbeddings.read()
    if settings.provider != "openai":
        raise SearchError("Evaluation requires the OpenAI provider.")
    metadata, assessments = assess_dataset(dataset, corpus.catalog)
    development = [a for a in assessments if a.case.split == "development"]
    families = [a for a in development if a.eligible]
    queries = {}
    keys = {}
    for family in families:
        for cid, text in family.case.retrieval_inputs.items():
            queries[cid] = Query.parse(text)
            keys[cid] = family.key
    if families:
        queries.update({cid: Query.parse(text) for cid, text in CONTROLS.items()})
    sizes = [len(q.text.encode()) for q in queries.values() if q.needs_vector]
    report: dict[str, object] = {
        "preview": not live,
        "retrieval_version": "retrieval-v1",
        "catalog_version": corpus.catalog.version,
        "dataset_version": metadata.version,
        "split": "development",
        "methods": METHODS,
        "cutoffs": CUTOFFS,
        "families": {a.case.family_id: a.revision for a in families},
        "excluded": len(development) - len(families),
        "case_ids": list(keys),
        "controls": list(CONTROLS) if families else [],
        "slots": len(queries),
        **settings.preview(len(sizes), sum(sizes)),
    }
    if not live:
        return report
    if not families:
        raise DatasetError("No reviewed, clean development cases.")
    collection = Collection.read(corpus, directory, require_vectors=True)
    observations = {mode: {cid: Observation() for cid in queries} for mode in METHODS}
    for cid, query in queries.items():
        start = monotonic()
        result = rank(collection, query, "keyword", max(CUTOFFS), candidates=True)
        observations["keyword"][cid] = Observation(result, (monotonic() - start) * 1000)

    provider: Session | None = None
    stop_reason = None
    try:
        async with session(settings, token_limit=settings.token_limit) as provider:
            for cid, query in queries.items():
                start = monotonic()
                requests_before = provider.requests
                try:
                    vector = (
                        (await provider.embed((query.text,)))[0]
                        if query.needs_vector
                        else None
                    )
                except (SearchError, asyncio.CancelledError) as exc:
                    if provider.requests > requests_before:
                        elapsed_ms = (monotonic() - start) * 1000
                        for mode in METHODS[1:]:
                            observations[mode][cid] = Observation(None, elapsed_ms)
                    if isinstance(exc, ProviderError):
                        continue
                    raise
                embedding_ms = (monotonic() - start) * 1000
                for mode in METHODS[1:]:
                    start = monotonic()
                    result = rank(
                        collection,
                        query,
                        mode,
                        max(CUTOFFS),
                        candidates=True,
                        vector=vector,
                    )
                    observations[mode][cid] = Observation(
                        result, embedding_ms + (monotonic() - start) * 1000
                    )
    except SearchError as exc:
        if provider is None:
            raise
        stop_reason = str(exc)
    cost = str(settings.cost(provider))
    report.update(
        complete=stop_reason is None
        and all(item.results is not None for item in observations["semantic"].values()),
        stop_reason=stop_reason,
        index_checksums=collection.manifest.checksums,
        shared_embedding={
            "requests": provider.requests,
            "tokens": provider.tokens,
            "estimated_usd": cost,
        },
        results={
            mode: {
                "standalone_estimated_usd": "0" if mode == "keyword" else cost,
                "at": {k: summarize(keys, items, k) for k in CUTOFFS},
                "cases": {cid: item.diagnostic() for cid, item in items.items()},
            }
            for mode, items in observations.items()
        },
        expansion={
            k: expansion_changes(
                keys, observations["hybrid"], observations["expanded"], k
            )
            for k in CUTOFFS
        },
    )
    return report
