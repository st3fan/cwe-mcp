"""Operator diagnostics for serve. Never log settings objects or provider text."""

import asyncio
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING

import numpy as np
import typer
from numpy.typing import NDArray
from openai import APIConnectionError, APIStatusError, APITimeoutError
from pydantic_ai.exceptions import (
    ModelConnectionError,
    ModelHTTPError,
    ModelTimeoutError,
)

from . import embeddings, reasoning
from .classification import ClassificationError
from .index import QUERY_PREFIX, Collection, Corpus, Manifest, SearchError, digest

if TYPE_CHECKING:
    from .server import Limits
    from .server_http import HTTPSettings
    from .web_limits import WebSettings


def log_settings(
    embedding: embeddings.Settings,
    reason: reasoning.Settings,
    limits: Limits,
    http: HTTPSettings | None,
    web: WebSettings | None,
) -> None:
    transport = f"HTTP port={http.http_port}" if http else "stdio"
    typer.echo(
        f"INFO Transport: {transport}, tool concurrency={limits.tool_concurrency}",
        err=True,
    )
    if web and web.enabled:
        typer.echo(
            f"INFO Web: enabled, concurrency={web.concurrency}, "
            f"limits={web.max_per_10_minutes}/10min, {web.max_per_day}/day",
            err=True,
        )
    else:
        typer.echo("INFO Web: disabled", err=True)
    typer.echo(
        f"INFO Provider: {embedding.provider}, "
        f"model checks={limits.check_models_on_startup}",
        err=True,
    )
    # Model IDs already have a bounded ASCII grammar. Also protect against a
    # credential accidentally substituted into a syntactically valid ID.
    secrets = [
        value.strip()
        for name, value in os.environ.items()
        if name.upper() in {"CWE_MCP_BEARER_TOKEN", "OPENAI_API_KEY", "OMLX_API_KEY"}
        and value.strip()
    ]
    for role, settings in (("Embedding", embedding), ("Classification", reason)):
        model = settings.model
        if any(secret in model for secret in secrets):
            model = "[redacted]"
        detail = (
            f"dimensions={settings.dimensions}"
            if isinstance(settings, embeddings.Settings)
            else f"max output tokens={settings.max_output_tokens}"
        )
        typer.echo(
            f"INFO {role} model: {model}, {detail}, timeout={settings.timeout_seconds}s, "
            f"deadline={settings.max_seconds}s, concurrency={settings.concurrency}, "
            f"max requests={settings.max_requests}",
            err=True,
        )


async def prepare_index(
    corpus: Corpus,
    directory: Path,
    profile: embeddings.Settings,
    checks: reasoning.Settings | None,
) -> Collection:
    def verified(status: str) -> Collection:
        try:
            collection = Collection.read(
                corpus, directory, require_vectors=True, profile=profile
            )
        except SearchError:
            raise SearchError(
                "Cannot verify hybrid collection. Restore a matching index or use a fresh volume."
            ) from None
        typer.echo(
            f"INFO Verified CWE {collection.catalog.version} hybrid index: "
            f"{status}, {collection.manifest.documents} entries",
            err=True,
        )
        return collection

    def checked() -> bool:
        if checks is None:
            return True
        try:
            with marker.open("rb") as stream:
                passed = stream.read(3) == b"ok"
        except FileNotFoundError:
            return False
        except OSError:
            raise SearchError("Cannot read the model check record.") from None
        if passed:
            typer.echo(
                "INFO Model checks skipped (already passed for this pair)", err=True
            )
        return passed

    if checks is None:
        typer.echo("INFO Model checks skipped (disabled)", err=True)
    else:
        pair = Manifest.cache_key(corpus, profile) + checks.model
        marker = directory.with_name(f".{directory.name}.{digest(pair.encode())}.check")

    # A verified warm start needs no write access. Recheck under the lock if
    # another process could still be checking the pair or building the index.
    collection = verified("reused") if directory.exists() else None
    if collection and checked():
        return collection
    async with embeddings.index_lock(
        directory, profile.max_seconds, startup=True
    ) as lock:
        if not collection and directory.exists():
            collection = verified("reused")
        reference = None
        if checks is not None and not checked():
            # Exclusive creation records an attempt before either network request.
            # An empty or partial file is never interpreted as a successful probe.
            if marker.exists():
                raise SearchError(
                    f"Previous model checks failed or were interrupted. {embeddings.RECOVERY}"
                )
            with marker.open("xb", buffering=0) as record:
                os.fsync(record.fileno())
                passed, reference = await check_models(
                    profile, checks, collection or corpus
                )
                if not passed:
                    raise SearchError(
                        f"Startup failed: model checks did not pass. {embeddings.RECOVERY}"
                    )
                if record.write(b"ok") != 2:
                    raise OSError
                os.fsync(record.fileno())
        if collection:
            return collection
        await embeddings.build(
            corpus, directory, live=True, startup_lock=lock, reference=reference
        )
        return verified("built")


def _failure(exc: ClassificationError | SearchError | TimeoutError) -> str:
    # The engine suppresses SDK diagnostics. Inspect only types and HTTP status,
    # never the original message, response, or arbitrary exception attributes.
    cause = exc.__context__
    if isinstance(cause, (APIStatusError, ModelHTTPError)):
        status = cause.status_code
        if type(status) is int and 100 <= status <= 599:
            return f"HTTP {status}"
    if isinstance(exc, TimeoutError) or isinstance(
        cause, (TimeoutError, APITimeoutError, ModelTimeoutError)
    ):
        return "timeout"
    if isinstance(cause, (APIConnectionError, ModelConnectionError)):
        return "connection failure"
    if isinstance(exc, embeddings.ProviderError):
        return exc.reason
    if isinstance(exc, embeddings.EmbeddingLimit) or (
        isinstance(exc, ClassificationError) and exc.code == "limit_reached"
    ):
        return "configured limit reached"
    return "invalid or incompatible response"


async def check_models(
    embedding: embeddings.Settings,
    reason: reasoning.Settings,
    source: Corpus | Collection,
) -> tuple[bool, NDArray[np.float32] | None]:
    # Use independent requests: an unavailable embedding service must not mask
    # a broken Responses route. Never use operator-configured retries here.
    loop = asyncio.get_running_loop()
    deadline = loop.time() + reason.max_seconds
    passed = True
    reference = None
    for role in ("Embedding", "Classification"):
        start = loop.time()
        if start >= deadline:
            typer.echo(
                f"ERROR {role} check skipped: startup deadline reached", err=True
            )
            return False, None
        typer.echo(f"INFO Checking {role.lower()} model", err=True)
        try:
            async with asyncio.timeout_at(deadline):
                if role == "Embedding":
                    profile = embedding.model_copy(update={"retries": 0})
                    async with embeddings.session(profile) as provider:
                        query = "Application crash"
                        if isinstance(source, Collection):
                            await provider.query(source, query)
                        elif profile.provider == "omlx":
                            # Compare the public reference row once the build has vectors.
                            first = next(iter(source.texts.values()))
                            matrix = await provider.embed((first, QUERY_PREFIX + query))
                            reference = matrix[0]
                        else:
                            await provider.embed((query,))
                else:
                    settings = reason.model_copy(update={"retries": 0})
                    prompt = json.dumps(
                        {"description": "An application crashed.", "candidates": []}
                    )
                    result = await reasoning.Reasoner(settings).decide(prompt)
                    result.check_structure()
        except (ClassificationError, SearchError, TimeoutError) as exc:
            passed = False
            level, outcome = "ERROR", _failure(exc)
        else:
            level, outcome = "INFO", "OK"
        elapsed = round((loop.time() - start) * 1000)
        typer.echo(f"{level} {role} check: {outcome} ({elapsed} ms)", err=True)
    return passed, reference
