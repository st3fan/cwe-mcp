"""Explicit, bounded embedding requests. No automatic fallback or repair."""

import asyncio
import fcntl
import os
import re
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from itertools import batched
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import BinaryIO

import httpx2
import numpy as np
from numpy.typing import NDArray
from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncOpenAI,
    OpenAIError,
    omit,
)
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
        self,
        reason: str = "invalid or incompatible response",
        *,
        message: str = "Embedding provider failed or returned invalid data.",
    ) -> None:
        super().__init__(message)
        self.reason = reason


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
            raise ProviderError(
                "embedding model changed",
                message="Embedding model changed. Check the index revision.",
            )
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
                    raise ProviderError("incompatible embedding dimensions")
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
                    if isinstance(exc, APIStatusError):
                        status = exc.status_code
                        if type(status) is int and 100 <= status <= 599:
                            raise ProviderError(f"HTTP {status}") from None
                        raise ProviderError() from None
                    if isinstance(exc, (TimeoutError, APITimeoutError)):
                        raise ProviderError("timeout") from None
                    raise ProviderError("connection failure") from None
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


_RETRY = (
    "Check the build logs. To retry with the same writable volume (charges may apply):\n"
    "docker compose run --rm cwe-mcp index build --version 5.1 --mode hybrid --live"
)
_FAILURE = re.compile(
    rb"HTTP [1-5][0-9]{2}|timeout|connection failure|invalid or incompatible response|"
    rb"incompatible embedding dimensions|embedding model changed during build|"
    rb"configured limit reached|index verification or storage failure|unexpected provider failure"
)
_STAGE = re.compile(
    rb"preparation|verification|publication|"
    rb"embedding (?:batch [1-9][0-9]{0,4}|batches [1-9][0-9]{0,4}-[1-9][0-9]{0,4})/[1-9][0-9]{0,4}"
)


def _reject_previous(lock: BinaryIO) -> None:
    # Never echo arbitrary file contents, including partial writes and legacy markers.
    marker = lock.read(128)
    if not marker:
        return
    detail = "Previous build record is invalid or incomplete."
    if marker.startswith(b"pending\n"):
        data = marker.removeprefix(b"pending\n")
        stage, separator, reason = data.partition(b"\n")
        if not data:
            detail = "Previous index build saved no progress or failure details."
        elif _FAILURE.fullmatch(data):  # Before stage checkpoints.
            detail = f"Previous index build failed: {data.decode()}."
        elif _STAGE.fullmatch(stage):
            if not separator:
                detail = f"Previous index build stopped without a result. Last stage: {stage.decode()}."
            elif _FAILURE.fullmatch(reason):
                detail = f"Previous index build failed: {reason.decode()} during {stage.decode()}."
    raise SearchError(
        f"No build attempted this start: automatic retry blocked. {detail} {_RETRY}"
    )


def check_previous_build(directory: Path) -> None:
    # Read-only diagnostics even when probes fail or building is disabled. A
    # writer still holding the lock hasn't left an interrupted attempt behind.
    with (
        suppress(OSError),
        directory.with_name(f".{directory.name}.lock").open("rb") as lock,
    ):
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if not directory.exists():
            _reject_previous(lock)


async def build(
    corpus: Corpus,
    directory: Path,
    live: bool,
    *,
    startup: bool = False,
    reference: NDArray[np.float32] | None = None,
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

    def verify_existing() -> None:
        collection = Collection.read(
            corpus, directory, require_vectors=True, profile=settings
        )
        # Another builder may have published while our startup checks ran.
        if reference is not None:
            assert collection.vectors is not None
            if reference @ collection.vectors[0] < 0.999:
                raise SearchError("Embedding model changed. Check the index revision.")

    reuse = directory.exists()
    if reuse:
        verify_existing()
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
        path = directory.with_name(f".{directory.name}.lock")
        with os.fdopen(
            os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600),
            "r+b",
            buffering=0,
        ) as lock:
            async with asyncio.timeout(settings.max_seconds):
                while True:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        await asyncio.sleep(0.1)
            if directory.exists():
                verify_existing()
                return report | {"reused": True, **settings.preview(0, 0)}
            if directory.is_symlink():
                raise SearchError("Choose a fresh index directory, not a broken link.")
            if startup:
                _reject_previous(lock)
            with TemporaryDirectory(dir=directory.parent) as temporary:
                started = monotonic()
                print(
                    f"INFO Building CWE {corpus.catalog.version} hybrid index: "
                    f"{len(texts)} documents, {len(batches)} batches",
                    file=sys.stderr,
                )
                progress = "preparation"

                def checkpoint(label: str) -> None:
                    nonlocal progress
                    # Never truncate the live guard before writing its replacement.
                    data = b"pending\n" + label.encode("ascii")
                    try:
                        lock.seek(0)
                        if lock.write(data) != len(data):
                            raise OSError
                        lock.truncate()
                        os.fsync(lock.fileno())
                    except OSError:
                        # Don't append a new failure to the previous checkpoint.
                        progress = ""
                        print(
                            f"ERROR Cannot save index progress before {label}",
                            file=sys.stderr,
                        )
                        raise
                    progress = label
                    print(f"INFO Starting {label}", file=sys.stderr)

                stage = Path(temporary) / "index"
                try:
                    checkpoint("preparation")
                    result = await _generate(
                        corpus, stage, settings, batches, reference, checkpoint
                    )
                    checkpoint("publication")
                    stage.rename(directory)
                except (SearchError, OSError) as exc:
                    if not progress:
                        raise SearchError(
                            "Check the writable cache volume before retrying."
                        ) from None
                    if isinstance(exc, ProviderError):
                        reason = exc.reason
                    elif isinstance(exc, EmbeddingLimit):
                        reason = (
                            "timeout"
                            if isinstance(exc.__context__, TimeoutError)
                            else "configured limit reached"
                        )
                    else:
                        reason = "index verification or storage failure"
                    # Append only a known category. A failed diagnostic write must
                    # never clear the guard or hide the original error.
                    if not _FAILURE.fullmatch(reason.encode()):
                        reason = "unexpected provider failure"
                    try:
                        data = b"\n" + reason.encode()
                        lock.seek(0, 2)
                        if lock.write(data) != len(data):
                            raise OSError
                        os.fsync(lock.fileno())
                    except OSError:
                        print(
                            "WARNING Cannot save index failure details", file=sys.stderr
                        )
                    raise SearchError(
                        f"Index build failed: {reason} during {progress}. {_RETRY}"
                    ) from None
                lock.truncate(0)
                elapsed = round((monotonic() - started) * 1000)
                print(f"INFO Index build completed ({elapsed} ms)", file=sys.stderr)
                return report | result
    except TimeoutError:
        raise SearchError("Timed out waiting for another index build.") from None
    except OSError:
        raise SearchError(
            "Cannot stage or publish index. Check the writable cache volume."
        ) from None


async def _generate(
    corpus: Corpus,
    directory: Path,
    settings: Settings,
    batches: list[tuple[str, ...]],
    reference: NDArray[np.float32] | None,
    checkpoint: Callable[[str], None],
) -> dict[str, object]:
    local = settings.provider == "omlx"
    matrices: list[NDArray[np.float32]] = []
    async with session(settings) as provider:
        for group in batched(batches, settings.concurrency):
            first = len(matrices) + 1
            span = (
                f"batch {first}"
                if len(group) == 1
                else f"batches {first}-{first + len(group) - 1}"
            )
            checkpoint(f"embedding {span}/{len(batches)}")
            started = monotonic()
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
            if reference is not None and reference @ matrices[0][0] < 0.999:
                raise ProviderError("embedding model changed during build")
            reference = None
            elapsed = round((monotonic() - started) * 1000)
            print(
                f"INFO Embedding {span}/{len(batches)} completed ({elapsed} ms)",
                file=sys.stderr,
            )
    checkpoint("verification")
    if local:
        for i in range(1, len(matrices)):
            if matrices[i][0] @ matrices[0][0] < 0.999:
                raise ProviderError("embedding model changed during build")
            matrices[i] = matrices[i][1:]
    publish(corpus, directory, np.concatenate(matrices), profile=settings)
    return {
        "requests": provider.requests,
        "tokens": provider.tokens,
        "estimated_usd": None if local else str(provider.estimated_usd),
    }
