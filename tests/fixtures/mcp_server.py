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
    assert request.url.path in ("/v1/embeddings", "/v1/responses")
    reasoning = request.url.path == "/v1/responses"
    inputs = json.loads(request.content)["input"]
    text = inputs[0]
    if reasoning:
        text = json.loads(text["content"])["description"]
    with (root / "calls").open("a") as calls:
        calls.write("reasoning\n" if reasoning else "embedding\n")
    failure = os.getenv("TEST_REASONING" if reasoning else "TEST_EMBEDDING")
    if not reasoning and len(inputs) > 1:
        failure = os.getenv("TEST_BUILD")
    if failure == "timeout":
        await asyncio.Event().wait()
    if failure == "connection":
        raise httpx2.ConnectError("private host", request=request)
    if failure == "malformed":
        return httpx2.Response(200, json={"error": "private response"})
    if failure and failure.isdigit():
        return httpx2.Response(int(failure), text="private response")
    if text == ("private reasoning failure" if reasoning else "private failure"):
        return httpx2.Response(503, text="private response")
    if text == ("private reasoning wait" if reasoning else "private wait"):
        (root / "started").touch()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            (root / "cancelled").touch()
            raise
    if reasoning:
        ranked: list[dict[str, object]] = [
            {
                "id": 999 if text == "private invalid" else 2,
                "role": "primary",
                "explanation": "The parent fits the description.",
                "review_justification": None,
            },
            {
                "id": 1,
                "role": "alternative",
                "explanation": "The variant may apply.",
                "review_justification": "The context supports the variant.",
            },
        ]
        if text == "private markup XYZ":
            ranked[0]["explanation"] = "<script>alert(1)</script>"
            ranked[1]["role"] = "coexisting"
        missing = "Which check failed?" if text == "private unclear" else None
        output = json.dumps(
            {"ranked": [] if missing else ranked, "missing_evidence": missing}
        )
        tokens = 2049 if text == "private over budget" else 21
        return httpx2.Response(
            200,
            json={
                "id": "resp_test",
                "object": "response",
                "created_at": 1234567890,
                "model": "gpt-5.4",
                "status": "completed",
                "output": [
                    {
                        "id": "msg_test",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [
                            {"type": "output_text", "text": output, "annotations": []}
                        ],
                    }
                ],
                "usage": {
                    "input_tokens": 123,
                    "output_tokens": tokens,
                    "total_tokens": 123 + tokens,
                },
            },
        )
    return httpx2.Response(
        200,
        json={
            "object": "list",
            "model": "text-embedding-3-small",
            "data": [
                {
                    "object": "embedding",
                    "index": i,
                    "embedding": [0.0, 1.0]
                    + [0.0] * (1 if failure == "short" else 1534),
                }
                for i in range(len(inputs))
            ],
            "usage": {"prompt_tokens": 1, "total_tokens": 1},
        },
    )


with patch.object(httpx2.AsyncHTTPTransport, "handle_async_request", respond):
    app()
