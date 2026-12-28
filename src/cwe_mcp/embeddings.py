"""Explicit, bounded embedding requests. No automatic fallback or repair."""

import asyncio
import fcntl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from itertools import batched
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx2
import numpy as np
from numpy.typing import NDArray
from openai import APIConnectionError, APIStatusError, AsyncOpenAI, OpenAIError, omit
from openai.types import CreateEmbeddingResponse
from pydantic import Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from .index import (
    QUERY_PREFIX,
    Collection,
    Corpus,
    EmbeddingSpec,
    SearchError,
    fields,
    publish,
)
from .provider import EmbeddingProfile


class Settings(EmbeddingProfile):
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
            raise SearchError(
                "Check provider settings, embedding model and revision."
            ) from None

    def cost(self, tokens: int) -> Decimal | None:
        if self.provider == "omlx":
            return None
        return (
            tokens * self.usd_per_million / 1_000_000 if self.usd_per_million else None
        )

    def require_live(self) -> SecretStr:
        if self.provider == "openai" and (
            not self.pricing_date or not self.usd_per_million or not self.max_usd
        ):
            raise SearchError(
                "Live embedding requires pricing date, USD per million and max USD."
            )
        key = self.key
        if not key or not key.get_secret_value().strip():
            raise SearchError("Live embedding requires OPENAI_API_KEY.")
        return key

    def allowance(self, inputs: tuple[str, ...]) -> int:
        # Disabling truncation does not guarantee rejection of oversized inputs.
        # Reserve a token per UTF-8 byte plus framing for local tokenizers.
        sizes = [
            len(s.encode()) + (16 if self.provider == "omlx" else 0) for s in inputs
        ]
        if self.max_input_tokens and max(sizes) > self.max_input_tokens:
            raise EmbeddingLimit("Input exceeds the embedding context limit.")
        return sum(sizes)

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


class BuildLimits(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CWE_MCP_BUILD_")
    max_requests: int | None = Field(default=None, gt=0, le=10000)
    max_usd: Decimal | None = Field(default=None, gt=0, max_digits=12, decimal_places=9)
    max_seconds: int | None = Field(default=None, gt=0, le=3600)


class ProviderError(SearchError):
    """One batch failed. No provider content crosses this boundary."""

    def __init__(
        self, message: str = "Embedding provider failed or returned invalid data."
    ) -> None:
        super().__init__(message)


class DimensionMismatch(ProviderError):
    """The provider returned vectors of the wrong size."""


class EmbeddingLimit(SearchError):
    """A request, cost or time limit interrupted the session."""


@dataclass
class Session:
    settings: Settings
    client: AsyncOpenAI
    requests: int = 0
    tokens: int = 0
    estimated_usd: Decimal = Decimal(0)

    async def query(self, collection: Collection, text: str) -> NDArray[np.float32]:
        spec = collection.manifest.embedding
        if (
            not spec
            or collection.vectors is None
            or spec != EmbeddingSpec.create(self.settings, spec.row_hashes)
        ):
            raise SearchError("Incompatible embedding index.")
        if self.settings.provider == "openai":
            matrix = await self.embed((text,))
            return matrix[0, :]
        # Re-embed one public row in the same request to detect a repointed alias.
        first = collection.catalog.entries[collection.manifest.rows[0][0]]
        matrix = await self.embed(("\n".join(fields(first)), QUERY_PREFIX + text))
        if matrix[0] @ collection.vectors[0] < 0.999:
            raise ProviderError("Embedding model changed. Check the index revision.")
        return matrix[1, :]

    async def embed(self, inputs: tuple[str, ...]) -> NDArray[np.float32]:
        settings = self.settings
        if not 1 <= len(inputs) <= 32 or any(
            not s.strip()
            or len(s.encode())
            > 4096 + (len(QUERY_PREFIX) if settings.provider == "omlx" else 0)
            for s in inputs
        ):
            raise SearchError("Invalid embedding batch.")
        allowance = settings.allowance(inputs)
        reserve = settings.cost(allowance) or Decimal(0)
        for attempt in range(1 + settings.retries):
            # No await between checking and reserving, including concurrent batches.
            if self.requests >= settings.max_requests or (
                settings.max_usd is not None
                and self.estimated_usd + reserve > settings.max_usd
            ):
                raise EmbeddingLimit("Embedding request or cost limit reached.")
            self.requests += 1
            self.estimated_usd += reserve
            try:
                async with asyncio.timeout(settings.timeout_seconds):
                    raw = await self.client.embeddings.with_raw_response.create(
                        input=list(inputs),
                        model=settings.model,
                        dimensions=settings.dimensions
                        if settings.provider == "openai"
                        else omit,
                        encoding_format="float",
                        extra_body={"truncation": False}
                        if settings.provider == "omlx"
                        else None,
                    )
                # The SDK's default parser coerces strings and booleans to numbers.
                response = CreateEmbeddingResponse.model_validate_json(
                    raw.content, strict=True
                )
                if (
                    getattr(response, "error", None) is not None
                    or response.model != settings.model
                    or len(response.data) != len(inputs)
                ):
                    raise ValueError
                rows = sorted(response.data, key=lambda item: item.index)
                if any(len(item.embedding) != settings.dimensions for item in rows):
                    raise DimensionMismatch()
                if any(item.index != i for i, item in enumerate(rows)):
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
                if not 0 < used <= allowance or response.usage.total_tokens != used:
                    raise ValueError
                self.tokens += used
                self.estimated_usd -= reserve - (settings.cost(used) or Decimal(0))
                return matrix
            except (TimeoutError, APIConnectionError, APIStatusError) as exc:
                if attempt == settings.retries or (
                    isinstance(exc, APIStatusError)
                    and exc.status_code != 429
                    and exc.status_code < 500
                ):
                    raise ProviderError() from None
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
        raise ProviderError() from None


@asynccontextmanager
async def session(settings: Settings) -> AsyncIterator[Session]:
    key = settings.require_live()

    async def guard(request: httpx2.Request) -> None:
        settings.guard(request, "embeddings")

    try:
        async with (
            asyncio.timeout(settings.max_seconds),
            httpx2.AsyncClient(
                trust_env=False,
                follow_redirects=False,
                event_hooks={"request": [guard]},
            ) as http,
        ):
            client = AsyncOpenAI(
                api_key=key.get_secret_value(),
                base_url=settings.base_url,
                http_client=http,
                timeout=settings.timeout_seconds,
                max_retries=0,
            )
            yield Session(settings, client)
    except TimeoutError:
        raise EmbeddingLimit("Embedding time limit reached.") from None


async def build(
    corpus: Corpus, directory: Path, live: bool, *, startup: bool = False
) -> dict[str, object]:
    settings = Settings.read()
    try:
        settings = settings.model_copy(
            update=BuildLimits().model_dump(exclude_none=True)
        )
    except ValidationError:
        raise SearchError("Check CWE_MCP_BUILD limits.") from None
    if startup:
        settings.retries = 0
    reuse = directory.exists()
    if reuse:
        Collection.read(corpus, directory, require_vectors=True, profile=settings)
    local = settings.provider == "omlx"
    # Leave space below the gateway's 4 MiB JSON response ceiling.
    width = min(32, 120_000 // settings.dimensions) if local else 32
    texts = tuple(corpus.texts.values())
    batches = [] if reuse else list(batched(texts, width - int(local)))
    if local:
        for i in range(1, len(batches)):
            batches[i] = (texts[0], *batches[i])
    allowance = sum(settings.allowance(batch) for batch in batches)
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
    settings.require_live()
    try:
        directory.parent.mkdir(parents=True, exist_ok=True)
        # Keep the lock inode stable for waiters. A nonempty lock records a
        # possibly charged attempt, even if the process was killed mid-request.
        with directory.with_name(f".{directory.name}.lock").open("a+b") as lock:
            async with asyncio.timeout(settings.max_seconds):
                while True:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        await asyncio.sleep(0.1)
            if directory.exists():
                Collection.read(
                    corpus, directory, require_vectors=True, profile=settings
                )
                return report | {"reused": True, **settings.preview(0, 0)}
            if directory.is_symlink():
                raise SearchError("Choose a fresh index directory, not a broken link.")
            if startup and lock.seek(0, 2):
                raise SearchError(
                    "Previous index build interrupted or failed. Check the provider and "
                    "retry explicitly with index build --version 5.1 --mode hybrid --live."
                )
            with TemporaryDirectory(dir=directory.parent) as temporary:
                lock.write(b"pending\n")
                lock.flush()
                stage = Path(temporary) / "index"
                result = await _generate(corpus, stage, settings, batches)
                stage.rename(directory)
                lock.truncate(0)
                return report | result
    except TimeoutError:
        raise SearchError("Timed out waiting for another index build.") from None
    except OSError:
        raise SearchError(
            "Cannot stage or publish index. Check the writable cache volume."
        ) from None


async def _generate(
    corpus: Corpus, directory: Path, settings: Settings, batches: list[tuple[str, ...]]
) -> dict[str, object]:
    local = settings.provider == "omlx"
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
    if local:
        for i in range(1, len(matrices)):
            if matrices[i][0] @ matrices[0][0] < 0.999:
                raise ProviderError("Embedding model changed during build.")
            matrices[i] = matrices[i][1:]
    publish(corpus, directory, np.concatenate(matrices), profile=settings)
    return {
        "requests": provider.requests,
        "tokens": provider.tokens,
        "estimated_usd": None if local else str(provider.estimated_usd),
    }
