"""Matched direct and grounded runs. Never persist the model's free text."""

import asyncio
from contextlib import nullcontext
from dataclasses import asdict
from datetime import date
from decimal import Decimal
from pathlib import Path
from time import monotonic
from typing import Annotated

from pydantic import Field, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from . import embeddings, index, reasoning
from .catalog import Catalog
from .classification import ClassificationError, Report
from .classifier import grounded_input, retrieve
from .evaluation import DatasetError, Split, assess_dataset
from .provider import Provider
from .retrieval_eval import EvaluationEmbeddings
from .scoring import (
    Attempt,
    Collection,
    EmbeddingRun,
    EmbeddingUsage,
    Outcome,
    PlannedFamily,
    Prediction,
    Recommendations,
    Run,
)
from .search import Query

type Dollars = Annotated[Decimal, Field(gt=0, max_digits=12, decimal_places=6)]


class EvaluationSettings(BaseSettings):
    """Both arms use the same reasoning configuration. Previews allow missing prices."""

    model_config = SettingsConfigDict(
        env_prefix="CWE_MCP_BASELINE_", hide_input_in_errors=True
    )

    model: (
        Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")] | None
    ) = None
    pricing_date: date | None = None
    input_usd_per_million: Dollars | None = None
    output_usd_per_million: Dollars | None = None
    max_usd: Dollars | None = None
    max_requests: int | None = Field(default=None, gt=0, le=30000)
    max_input_tokens: int = Field(default=4096, gt=0, le=1000000)
    max_output_tokens: int = Field(default=2048, ge=16, le=100000)
    max_seconds: int = Field(default=300, gt=0, le=86400)
    timeout_seconds: int = Field(default=30, gt=0, le=600)
    retries: int = Field(default=0, ge=0, le=2)

    @property
    def reserve(self) -> Decimal | None:
        if self.input_usd_per_million is None or self.output_usd_per_million is None:
            return None
        return (
            self.max_input_tokens * self.input_usd_per_million
            + self.max_output_tokens * self.output_usd_per_million
        ) / 1000000


async def collect(
    directory: Path,
    catalog: Catalog,
    split: Split,
    repetitions: int,
    live: bool,
    output: Path | None,
    hybrid: tuple[index.Corpus, Path] | None,
) -> dict[str, object]:
    try:
        if Provider().provider != "openai":
            raise DatasetError("Evaluation requires the OpenAI provider.")
        settings = EvaluationSettings()
    except ValidationError:
        raise DatasetError("Invalid CWE_MCP_BASELINE_ settings.") from None
    embedding = EvaluationEmbeddings.read() if hybrid else None
    if hybrid and "max_input_tokens" not in settings.model_fields_set:
        settings.max_input_tokens = 32768
    metadata, assessments = assess_dataset(directory, catalog)
    selected = [a for a in assessments if a.case.split == split and a.eligible]
    families = tuple(
        PlannedFamily(family_id=a.case.family_id, revision=a.revision) for a in selected
    )
    try:
        inputs = {
            cid: Report(description=text, context=a.case.context)
            for a in selected
            for cid, text in a.case.wordings.items()
        }
    except ValidationError:
        raise DatasetError("An evaluation input exceeds the report limits.") from None
    slots = len(inputs) * repetitions
    attempts = slots * (1 + settings.retries)
    reserve = settings.reserve
    prompt_version = "grounded-v1" if hybrid else "direct-v2"
    retrieval_version = "hybrid-top10-v1" if hybrid else None
    if not live:
        if output is not None:
            raise DatasetError("Preview writes no run. Omit --output.")
        limit = min(attempts, settings.max_requests or attempts)
        ceiling = reserve * limit if reserve is not None else None
        if ceiling is not None and settings.max_usd is not None:
            ceiling = min(ceiling, settings.max_usd)
        preview: dict[str, object] = {
            "preview": True,
            "dataset_version": metadata.version,
            "catalog_version": catalog.version,
            "prompt_version": prompt_version,
            "retrieval_version": retrieval_version,
            "answer_format": "explained-v1",
            "split": split,
            "families": [f.model_dump() for f in families],
            "excluded": sum(a.case.split == split for a in assessments) - len(families),
            "case_ids": list(inputs),
            "repetitions": repetitions,
            "slots": slots,
            "attempts_with_retries": attempts,
            "settings": settings.model_dump(mode="json"),
            "request_ceiling": limit,
            "max_input_tokens_total": limit * settings.max_input_tokens,
            "max_output_tokens_total": limit * settings.max_output_tokens,
            "full_plan_usd": str(reserve * attempts) if reserve is not None else None,
            "estimated_ceiling_usd": str(ceiling) if ceiling is not None else None,
            "reserve_per_attempt_usd": str(reserve) if reserve is not None else None,
        }
        if embedding:
            queries = [Query.parse(report.query) for report in inputs.values()]
            sizes = [len(q.text.encode()) for q in queries if q.needs_vector]
            preview["embedding"] = embedding.preview(
                len(sizes) * repetitions, sum(sizes) * repetitions
            )
        return preview
    if not families:
        raise DatasetError("No reviewed, clean cases in this split.")
    if output is None:
        raise DatasetError("Live collection requires --output with a new file name.")
    if (
        not settings.model
        or not settings.pricing_date
        or not settings.max_requests
        or not settings.max_usd
        or reserve is None
    ):
        raise DatasetError(
            "Live collection requires model, dated input and output prices, max requests and max USD."
        )
    if reserve > settings.max_usd:
        raise DatasetError("Budget cannot cover one bounded request.")
    try:
        reasoner = reasoning.Reasoner(
            reasoning.Settings.model_validate(
                {
                    **settings.model_dump(include=set(reasoning.Settings.model_fields)),
                    "concurrency": 1,
                }
            )
        )
    except ClassificationError:
        raise DatasetError("Live collection requires OPENAI_API_KEY.") from None
    pool = index.Collection.read(*hybrid, require_vectors=True) if hybrid else None
    run = Run(
        format_version=1,
        scoring_version=1,
        dataset_version=metadata.version,
        catalog_version=catalog.version,
        method="grounded" if hybrid else "direct",
        split=split,
        families=families,
        repetitions=repetitions,
        predictions=(),
        model=settings.model,
        settings={"max_tokens": settings.max_output_tokens},
        answer_format="explained-v1",
        prompt_version=prompt_version,
        retrieval_version=retrieval_version,
    )
    summary = Collection(
        **settings.model_dump(exclude={"model"}),
        requests=0,
        estimated_usd=Decimal(0),
        elapsed_ms=0,
        stop_reason="complete",
    )
    started = monotonic()
    predictions: list[Prediction] = []
    session = (
        embeddings.session(embedding, token_limit=embedding.token_limit)
        if embedding
        else nullcontext(None)
    )
    try:
        async with session as provider:
            with output.open("x", encoding="utf-8") as stream:
                try:
                    async with asyncio.timeout(settings.max_seconds):
                        await _collect(
                            inputs,
                            repetitions,
                            predictions,
                            reasoner,
                            provider,
                            pool,
                            summary,
                            reserve,
                        )
                except TimeoutError:
                    summary.stop_reason = "duration"
                except asyncio.CancelledError:
                    summary.stop_reason = "duration"
                    raise
                finally:
                    summary.requests = len(reasoner.attempts)
                    summary.elapsed_ms = round((monotonic() - started) * 1000)
                    if provider and pool and embedding:
                        summary.embedding = EmbeddingRun(
                            settings=provider.settings.model_dump(mode="json"),
                            catalog_sha256=pool.manifest.catalog_sha256,
                            checksums=pool.manifest.checksums,
                            requests=provider.requests,
                            tokens=provider.tokens,
                            estimated_usd=embedding.cost(provider),
                            latency_ms=sum(
                                p.embedding.latency_ms
                                for p in predictions
                                if p.embedding
                            ),
                        )
                        summary.estimated_usd += summary.embedding.estimated_usd
                    run.predictions = tuple(predictions)
                    run.collection = summary
                    stream.write(run.model_dump_json(indent=2) + "\n")
    except embeddings.EmbeddingLimit:
        # The outer embedding session expired; the partial run was saved above.
        if run.collection is None:
            raise
    except OSError:
        raise DatasetError(
            "Cannot write run. Use a new, writable output path."
        ) from None
    return summary.model_dump(mode="json")


async def _collect(
    inputs: dict[str, Report],
    repetitions: int,
    predictions: list[Prediction],
    reasoner: reasoning.Reasoner,
    provider: embeddings.Session | None,
    pool: index.Collection | None,
    summary: Collection,
    reserve: Decimal,
) -> None:
    for cid, report in inputs.items():
        for repetition in range(1, repetitions + 1):
            before = len(reasoner.attempts)
            candidates = None
            usage = None
            raw = None
            outcome: Outcome = "provider_failure"
            try:
                # Failed attempts without usage consume the full allowance, including retries.
                remaining = int((summary.max_usd - summary.estimated_usd) // reserve)
                reasoner.settings.max_requests = min(
                    summary.max_requests, before + remaining
                )
                reasoner.check_limits()
                if provider and pool:
                    outcome = "retrieval_failure"
                    start = monotonic()
                    prices = provider.settings
                    assert isinstance(prices, EvaluationEmbeddings)
                    requests, tokens, cost = (
                        provider.requests,
                        provider.tokens,
                        prices.cost(provider),
                    )
                    try:
                        candidates = await retrieve(pool, provider, report)
                    finally:
                        usage = EmbeddingUsage(
                            requests=provider.requests - requests,
                            tokens=provider.tokens - tokens,
                            estimated_usd=prices.cost(provider) - cost,
                            latency_ms=round((monotonic() - start) * 1000),
                        )
                    if not candidates:
                        outcome = "no_candidates"
                        continue
                    prompt = grounded_input(pool.catalog, report, candidates)
                else:
                    prompt = report.model_dump_json()
                outcome = "provider_failure"
                proposal = await reasoner.decide(prompt, grounded=pool is not None)
                if proposal.ranked:
                    raw = Recommendations(
                        ranked=tuple(c.id for c in proposal.ranked),
                        coexisting=tuple(
                            c.id for c in proposal.ranked if c.role == "coexisting"
                        ),
                    )
                if pool and candidates:
                    proposal.validate_mapping(pool.catalog, candidates)
                else:
                    proposal.check_structure()
                outcome = "answered" if raw else "abstained"
            except ValidationError:
                outcome = "validation_failure"
            except ClassificationError as exc:
                if exc.code == "invalid_output":
                    outcome = "validation_failure"
                elif exc.code == "limit_reached" and not reasoner.stop_reason:
                    summary.stop_reason = "embedding_limit"
                elif (
                    exc.code == "provider_failure" and len(reasoner.attempts) == before
                ):
                    summary.stop_reason = "provider_error"
            finally:
                sent = reasoner.attempts[before:]
                if sent or candidates is not None or (usage and usage.requests):
                    attempts = tuple(
                        Attempt(
                            **asdict(item),
                            estimated_usd=(
                                (
                                    item.input_tokens * summary.input_usd_per_million
                                    + item.output_tokens
                                    * summary.output_usd_per_million
                                )
                                / 1_000_000
                                if item.input_tokens and item.output_tokens
                                else reserve
                            ),
                            outcome=outcome if item is sent[-1] else "provider_failure",
                        )
                        for item in sent
                    )
                    summary.estimated_usd += sum(a.estimated_usd for a in attempts)
                    predictions.append(
                        Prediction(
                            case_id=cid,
                            repetition=repetition,
                            outcome=outcome,
                            candidates=candidates,
                            raw=raw,
                            final=raw if outcome == "answered" else None,
                            attempts=attempts,
                            embedding=usage,
                        )
                    )
            if (
                reasoner.stop_reason == "requests"
                and len(reasoner.attempts) < summary.max_requests
            ):
                summary.stop_reason = "budget"
            elif reasoner.stop_reason:
                summary.stop_reason = reasoner.stop_reason
            if summary.stop_reason != "complete":
                return
