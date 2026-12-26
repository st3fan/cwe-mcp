"""Launch the installed CLI with simulated OpenAI responses in a child process."""

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import patch

import httpx2

from cwe_mcp.cli import app

root = Path(os.environ["CWE_MCP_CATALOG_DIR"])


async def respond(
    transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
) -> httpx2.Response:
    assert request.url.path == "/v1/embeddings"
    text = json.loads(request.content)["input"][0]
    with (root / "calls").open("a") as calls:
        calls.write("embedding\n")
    if text == "private failure":
        return httpx2.Response(503, text="private response")
    if text == "private wait":
        (root / "started").touch()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            (root / "cancelled").touch()
            raise
    return httpx2.Response(
        200,
        json={
            "object": "list",
            "model": "text-embedding-3-small",
            "data": [
                {
                    "object": "embedding",
                    "index": 0,
                    "embedding": [0.0, 1.0] + [0.0] * 1534,
                }
            ],
            "usage": {"prompt_tokens": 1, "total_tokens": 1},
        },
    )


with patch.object(httpx2.AsyncHTTPTransport, "handle_async_request", respond):
    app()
