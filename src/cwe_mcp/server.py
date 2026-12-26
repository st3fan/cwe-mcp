"""FastMCP boundary. Configure the process before importing this module."""

import sys

import anyio
import mcp.types as mt
from fastmcp import FastMCP
from fastmcp.exceptions import NotFoundError, ToolError, ValidationError
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.server.stdio import stdio_server

from .catalog import Catalog, CatalogLookup, parse_identifier

MAX_MESSAGE_BYTES = 64 * 1024


class ToolBoundary(Middleware):
    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        try:
            return await call_next(context)
        except NotFoundError:
            raise ToolError("Unknown tool. List tools for supported names.") from None
        except ValidationError:
            raise ToolError("Invalid arguments. Check the tool input schema.") from None


def tools(catalog: Catalog) -> FastMCP:
    server = FastMCP(
        "cwe-mcp",
        middleware=[ToolBoundary()],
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
