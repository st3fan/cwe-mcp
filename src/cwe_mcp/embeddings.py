"""Explicit, budgeted OpenAI embedding requests. No automatic fallback or repair."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from itertools import batched
from pathlib import Path
from typing import Literal

import httpx2
import numpy as np
from numpy.typing import NDArray
from openai import APIConnectionError, APIStatusError, AsyncOpenAI, OpenAIError
from openai.types import CreateEmbeddingResponse
from pydantic import Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from .index import Collection, Corpus, SearchError, publish


class Credentials(BaseSettings):
    openai_api_key: SecretStr | None = None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CWE_MCP_EMBEDDING_", hide_input_in_errors=True
    )
    model: Literal["text-embedding-3-small"] = "text-embedding-3-small"
    dimensions: int = Field(default=1536, ge=1536, le=1536)
    pricing_date: date | None = None
    usd_per_million: Decimal | None = Field(
        default=None, gt=0, max_digits=12, decimal_places=6
    )
    max_usd: Decimal | None = Field(default=None, gt=0, max_digits=12, decimal_places=9)
    max_requests: int = Field(default=50, gt=0, le=10000)
    retries: int = Field(default=0, ge=0, le=2)
    concurrency: int = Field(default=1, gt=0, le=4)
    timeout_seconds: int = Field(default=30, gt=0, le=120)
    max_seconds: int = Field(default=300, gt=0, le=3600)

    @classmethod
    def read(cls) -> Settings:
        try:
            return cls()
        except ValidationError:
            raise SearchError("Invalid CWE_MCP_EMBEDDING_ settings.") from None

    def cost(self, tokens: int) -> Decimal | None:
        return (
            tokens * self.usd_per_million / 1_000_000 if self.usd_per_million else None
        )

    def require_live(self) -> SecretStr:
        if not self.pricing_date or not self.usd_per_million or not self.max_usd:
            raise SearchError(
                "Live embedding requires pricing date, USD per million and max USD."
            )
        key = Credentials().openai_api_key
        if not key or not key.get_secret_value().strip():
            raise SearchError("Live embedding requires OPENAI_API_KEY.")
        return key

    def preview(self, requests: int, allowance: int) -> dict[str, object]:
        attempts = 1 + self.retries
        cost = self.cost(allowance * attempts)
        return {
            "settings": self.model_dump(mode="json"),
            "batches": requests,
            "attempts_with_retries": requests * attempts,
            "token_allowance_with_retries": allowance * attempts,
            "full_plan_usd": str(cost) if cost is not None else None,
        }


class ProviderError(SearchError):
    """One batch failed. No provider content crosses this boundary."""


class EmbeddingLimit(SearchError):
    """A request, cost or time limit interrupted the session."""


@dataclass
class Session:
    settings: Settings
    client: AsyncOpenAI
    requests: int = 0
    tokens: int = 0
    estimated_usd: Decimal = Decimal(0)

    async def embed(self, inputs: tuple[str, ...]) -> NDArray[np.float32]:
        settings = self.settings
        if not 1 <= len(inputs) <= 32 or any(
            not s.strip() or len(s.encode()) > 4096 for s in inputs
        ):
            raise SearchError("Invalid embedding batch.")
        allowance = sum(len(s.encode()) for s in inputs)
        reserve = settings.cost(allowance)
        assert reserve is not None and settings.max_usd is not None
        for attempt in range(1 + settings.retries):
            # No await between checking and reserving, including concurrent batches.
            if (
                self.requests >= settings.max_requests
                or self.estimated_usd + reserve > settings.max_usd
            ):
                raise EmbeddingLimit("Embedding request or cost limit reached.")
            self.requests += 1
            self.estimated_usd += reserve
            try:
                async with asyncio.timeout(settings.timeout_seconds):
                    raw = await self.client.embeddings.with_raw_response.create(
                        input=list(inputs),
                        model=settings.model,
                        dimensions=settings.dimensions,
                        encoding_format="float",
                    )
                # The SDK's default parser coerces strings and booleans to numbers.
                response = CreateEmbeddingResponse.model_validate_json(
                    raw.content, strict=True
                )
                if response.model != settings.model or len(response.data) != len(
                    inputs
                ):
                    raise ValueError
                rows = sorted(response.data, key=lambda item: item.index)
                if any(
                    item.index != i or len(item.embedding) != settings.dimensions
                    for i, item in enumerate(rows)
                ):
                    raise ValueError
                with np.errstate(over="raise", invalid="raise"):
                    matrix = np.asarray(
                        [item.embedding for item in rows], dtype=np.float32
                    )
                    norms = np.linalg.norm(
                        matrix.astype(np.float64), axis=1, keepdims=True
                    )
                    if not np.isfinite(norms).all() or not (norms > 0).all():
                        raise ValueError
                    matrix /= norms
                used = response.usage.prompt_tokens
                if not 0 < used <= allowance:
                    raise ValueError
                self.tokens += used
                self.estimated_usd -= reserve - (settings.cost(used) or Decimal(0))
                return matrix
            except (TimeoutError, APIConnectionError, APIStatusError) as exc:
                if (
                    isinstance(exc, APIStatusError)
                    and exc.status_code != 429
                    and exc.status_code < 500
                ):
                    break
                if attempt < settings.retries:
                    await asyncio.sleep(2**attempt)
            except (
                OpenAIError,
                httpx2.HTTPError,
                ArithmeticError,
                ValueError,
                TypeError,
                AttributeError,
                LookupError,
            ):
                break
        raise ProviderError(
            "Embedding provider failed or returned invalid data."
        ) from None


@asynccontextmanager
async def session(settings: Settings) -> AsyncIterator[Session]:
    key = settings.require_live()
    try:
        async with (
            asyncio.timeout(settings.max_seconds),
            httpx2.AsyncClient(trust_env=False, follow_redirects=False) as http,
        ):
            client = AsyncOpenAI(
                api_key=key.get_secret_value(),
                base_url="https://api.openai.com/v1",
                http_client=http,
                timeout=settings.timeout_seconds,
                max_retries=0,
            )
            yield Session(settings, client)
    except TimeoutError:
        raise EmbeddingLimit("Embedding time limit reached.") from None


async def build(corpus: Corpus, directory: Path, live: bool) -> dict[str, object]:
    settings = Settings.read()
    reuse = directory.exists()
    if reuse:
        Collection.read(corpus, directory, require_vectors=True)
    batches = [] if reuse else list(batched(corpus.texts.values(), 32))
    allowance = sum(len(text.encode()) for batch in batches for text in batch)
    report = {
        "preview": not live,
        "reused": reuse,
        "catalog_version": corpus.catalog.version,
        "rows": len(corpus.texts),
        **settings.preview(len(batches), allowance),
    }
    if not live or reuse:
        return report
    if len(batches) > settings.max_requests or (
        settings.max_usd and (settings.cost(allowance) or 0) > settings.max_usd
    ):
        raise SearchError("Embedding limits cannot cover the build.")
    matrices: list[NDArray[np.float32]] = []
    async with session(settings) as provider:
        for group in batched(batches, settings.concurrency):
            try:
                async with asyncio.TaskGroup() as tasks:
                    pending = [
                        tasks.create_task(provider.embed(batch)) for batch in group
                    ]
            except ExceptionGroup as errors:
                if isinstance(errors.exceptions[0], SearchError):
                    raise errors.exceptions[0] from None
                raise
            matrices.extend(task.result() for task in pending)
    publish(corpus, directory, np.concatenate(matrices))
    return {
        **report,
        "requests": provider.requests,
        "tokens": provider.tokens,
        "estimated_usd": str(provider.estimated_usd),
    }
