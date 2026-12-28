"""FastMCP boundary. Configure the process before importing this module."""

import asyncio
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Literal

import anyio
import mcp.types as mt
from fastmcp import FastMCP
from fastmcp.exceptions import NotFoundError, ToolError, ValidationError
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.server.stdio import stdio_server
from pydantic import Field, TypeAdapter
from pydantic import ValidationError as SettingsError
from pydantic_settings import BaseSettings, SettingsConfigDict

from . import embeddings
from .catalog import CatalogLookup, parse_identifier
from .classification import ClassificationError, Report, Result
from .classifier import Classifier
from .index import SearchError
from .reasoning import Reasoner, Settings
from .search import MAX_QUERY_BYTES, Query, Results, search

MAX_MESSAGE_BYTES = 64 * 1024


class Limits(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CWE_MCP_", hide_input_in_errors=True)

    tool_concurrency: int = Field(default=8, ge=1, le=128)
    check_models_on_startup: bool = False
    classification_cache_enabled: bool = True


@asynccontextmanager
async def admit(slots: asyncio.Semaphore) -> AsyncIterator[None]:
    if slots.locked():
        raise ToolError("busy: retry later.")
    async with slots:
        yield


class ToolBoundary(Middleware):
    def __init__(self, limit: int) -> None:
        self.slots = asyncio.Semaphore(limit)

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        try:
            async with admit(self.slots):
                return await call_next(context)
        except NotFoundError:
            raise ToolError("Unknown tool. List tools for supported names.") from None
        except ValidationError:
            raise ToolError("Invalid arguments. Check the tool input schema.") from None


def validate_startup(embedding: embeddings.Settings) -> tuple[Limits, Settings]:
    """Reject invalid serving settings before spending a catalog build budget."""
    embedding.require_live()
    reserve = embedding.cost(MAX_QUERY_BYTES)
    if embedding.provider == "openai" and (
        reserve is None or not embedding.max_usd or reserve > embedding.max_usd
    ):
        raise SearchError("Embedding budget must cover one 4096-byte query.")
    try:
        reasoning = Settings.model_validate({})
        Reasoner(reasoning)
    except SettingsError:
        raise ClassificationError("configuration_error") from None
    return Limits(), reasoning


def tools(classifier: Classifier, limits: Limits) -> FastMCP:
    collection = classifier.collection
    catalog = collection.catalog
    classify = classifier.for_interface()
    cache_notice = (
        " The server reuses results in memory for identical reports."
        if classifier.cache_enabled
        else ""
    )
    embedding = classifier.embedding
    destination = embedding.destination
    processing = "paid embedding" if embedding.provider == "openai" else "embedding"
    server = FastMCP(
        "cwe-mcp",
        middleware=[ToolBoundary(limits.tool_concurrency)],
        strict_input_validation=True,
        mask_error_details=True,
    )

    @server.tool
    async def get_cwe(identifier: str) -> CatalogLookup:
        """Look up a known CWE such as 'CWE-79' or '79' locally. Returns MITRE's record, mapping guidance, eligibility and references."""
        try:
            number = parse_identifier(identifier)
        except ValueError as exc:
            raise ToolError(str(exc)) from None
        result = catalog.lookup(number)
        if result is None:
            raise ToolError(f"Unknown CWE identifier in release {catalog.version}.")
        return result

    @server.tool(
        description=f"Find ranked catalog entries, including entries excluded from mapping. Keyword search stays local. Only choose semantic or hybrid with permission to send the query to {destination} for {processing}. Use at most 4096 UTF-8 bytes."
    )
    async def search_cwe(
        query: str,
        mode: Literal["keyword", "semantic", "hybrid"] = "keyword",
        limit: Annotated[int, Field(ge=1, le=50)] = 10,
    ) -> Results:
        try:
            if mode == "keyword" or not Query.parse(query).needs_vector:
                return await search(collection, query, limit, mode)
            async with admit(classifier.paid_slots):
                return await search(collection, query, limit, mode)
        except embeddings.EmbeddingLimit:
            raise ToolError("limit_reached: check embedding limits.") from None
        except embeddings.ProviderError:
            raise ToolError("provider_failure: embedding failed.") from None
        except SearchError as exc:
            raise ToolError(str(exc)) from None

    # Keep the union of object results at the root, as in the CLI.
    @server.tool(
        output_schema={"type": "object", **TypeAdapter(Result).json_schema()},
        description=f"Map a reported vulnerability to ranked CWEs or return abstained or no_candidates. Set live to true only with permission to send the report and catalog evidence to {destination} for {processing} and reasoning. Use at most 4096 UTF-8 bytes including the newline before optional context.{cache_notice}",
    )
    async def classify_vulnerability(
        description: str,
        # Pydantic accepts 1 for Literal[True], even in strict mode.
        live: Annotated[bool, Field(strict=True, json_schema_extra={"const": True})],
        context: str | None = None,
    ) -> Result:
        if live is not True:
            raise ToolError(
                f"Classification requires live: true to send data to {destination}."
            )
        try:
            report = Report(description=description, context=context)
        except ValueError:
            raise ToolError(
                "Expected nonblank report fields without NUL, at most 4096 UTF-8 bytes combined."
            ) from None
        try:
            return await classify(report)
        except ClassificationError as exc:
            messages = {
                "busy": "retry later.",
                "configuration_error": "check server settings.",
                "limit_reached": "check request, time, token and cost limits.",
                "retrieval_failure": "could not retrieve candidates.",
                "provider_failure": "reasoning request failed.",
                "invalid_output": "the model response failed validation.",
            }
            raise ToolError(f"{exc.code}: {messages[exc.code]}") from None

    return server


class BoundedInput(anyio.AsyncFile[str]):
    async def readline(self) -> str:
        line = await anyio.to_thread.run_sync(
            sys.stdin.buffer.readline, MAX_MESSAGE_BYTES + 1
        )
        if len(line) > MAX_MESSAGE_BYTES:
            raise ValueError("MCP message too large")
        return line.decode("utf-8")


async def run_stdio(server: FastMCP) -> None:
    # FastMCP's default stdio runner cannot supply a bounded input stream.
    sdk = server._mcp_server
    async with stdio_server(stdin=BoundedInput(sys.stdin)) as (reader, writer):
        await sdk.run(reader, writer, sdk.create_initialization_options())
