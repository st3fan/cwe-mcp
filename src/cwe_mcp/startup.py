"""Operator diagnostics for serve. Never log settings objects or provider text."""

import asyncio
import json
import os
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
from .index import QUERY_PREFIX, Collection, Corpus, SearchError

if TYPE_CHECKING:
    from .server import Limits
    from .server_http import HTTPSettings
    from .web_limits import WebSettings


def log_settings(
    embedding: embeddings.Settings,
    reason: reasoning.Settings,
    limits: Limits,
    build: bool,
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
        f"INFO Provider: {embedding.provider}, index on startup={build}, "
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
    for role, settings in (("Embedding", embedding), ("Reasoning", reason)):
        model = settings.model
        if any(secret in model for secret in secrets):
            model = "[redacted]"
        detail = (
            f"dimensions={settings.dimensions}"
            if isinstance(settings, embeddings.Settings)
            else f"max output tokens={settings.max_output_tokens}"
        )
        cost = f", max USD={settings.max_usd}" if settings.max_usd is not None else ""
        typer.echo(
            f"INFO {role} model: {model}, {detail}, timeout={settings.timeout_seconds}s, "
            f"deadline={settings.max_seconds}s, concurrency={settings.concurrency}, "
            f"max requests={settings.max_requests}{cost}",
            err=True,
        )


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
    for role in ("Embedding", "Reasoning"):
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
