"""FastMCP boundary. Configure the process before importing this module."""

import asyncio
import sys
from typing import Annotated, Literal

import anyio
import mcp.types as mt
from fastmcp import FastMCP
from fastmcp.exceptions import NotFoundError, ToolError, ValidationError
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.server.stdio import stdio_server
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from . import embeddings
from .catalog import CatalogLookup, parse_identifier
from .index import Collection, SearchError
from .search import MAX_QUERY_BYTES, Query, Results, search

MAX_MESSAGE_BYTES = 64 * 1024


class Limits(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CWE_MCP_", hide_input_in_errors=True)

    tool_concurrency: int = Field(default=8, ge=1, le=128)
    reasoning_concurrency: int = Field(default=1, ge=1, le=16)


class ToolBoundary(Middleware):
    def __init__(self, limit: int) -> None:
        self.slots = asyncio.Semaphore(limit)

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        if self.slots.locked():
            raise ToolError("busy: retry later.")
        try:
            async with self.slots:
                return await call_next(context)
        except NotFoundError:
            raise ToolError("Unknown tool. List tools for supported names.") from None
        except ValidationError:
            raise ToolError("Invalid arguments. Check the tool input schema.") from None


def tools(collection: Collection) -> FastMCP:
    catalog = collection.catalog
    embedding = embeddings.Settings.read()
    embedding.require_live()
    reserve = embedding.cost(MAX_QUERY_BYTES)
    if reserve is None or not embedding.max_usd or reserve > embedding.max_usd:
        raise SearchError("Embedding budget must cover one 4096-byte query.")
    limits = Limits()
    paid = asyncio.Semaphore(limits.reasoning_concurrency)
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

    @server.tool
    async def search_cwe(
        query: str,
        mode: Literal["keyword", "semantic", "hybrid"] = "keyword",
        limit: Annotated[int, Field(ge=1, le=50)] = 10,
    ) -> Results:
        """Find ranked catalog entries, including entries excluded from mapping. Keyword search stays local. Only choose semantic or hybrid with permission to send the query to OpenAI for paid embedding. Use at most 4096 UTF-8 bytes."""
        try:
            if mode == "keyword" or not Query.parse(query).needs_vector:
                return await search(collection, query, limit, mode)
            if paid.locked():
                raise ToolError("busy: retry later.")
            async with paid:
                return await search(collection, query, limit, mode)
        except embeddings.EmbeddingLimit:
            raise ToolError("limit_reached: check embedding limits.") from None
        except embeddings.ProviderError:
            raise ToolError("provider_failure: embedding failed.") from None
        except SearchError as exc:
            raise ToolError(str(exc)) from None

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
