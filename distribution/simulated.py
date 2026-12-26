"""Test-only OpenAI transport for the published collection. Never copied into the image."""

import json
import runpy
from pathlib import Path
from unittest.mock import patch

import httpx2
import numpy as np


async def respond(
    transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
) -> httpx2.Response:
    body = json.loads(request.content)
    if request.url.path == "/v1/embeddings":
        assert body["model"] == "text-embedding-3-small"
        # Deliberately disagree with the keyword query to expose both channels.
        rows = json.loads(Path("data/indexes/5.1/manifest.json").read_bytes())["rows"]
        vectors = np.fromfile("data/indexes/5.1/vectors.f32", dtype="<f4").reshape(
            -1, 1536
        )
        vector = vectors[[number for number, _ in rows].index(532)].tolist()
        return httpx2.Response(
            200,
            json={
                "object": "list",
                "model": body["model"],
                "data": [{"object": "embedding", "index": 0, "embedding": vector}],
                "usage": {"prompt_tokens": 10, "total_tokens": 10},
            },
        )
    assert request.url.path == "/v1/responses" and body["model"] == "gpt-5.4-mini"
    report = json.loads(body["input"][0]["content"])
    assert "private-report" in report["description"]
    assert {532, 779} <= {c["id"] for c in report["candidates"]}
    output = json.dumps(
        {
            "missing_evidence": None,
            "ranked": [
                {
                    "id": 532,
                    "role": "primary",
                    "explanation": "The log contains sensitive information.",
                    "review_justification": None,
                },
                {
                    "id": 779,
                    "role": "alternative",
                    "explanation": "The handler may record excessive data.",
                    "review_justification": None,
                },
            ],
        }
    )
    return httpx2.Response(
        200,
        json={
            "id": "resp_test",
            "object": "response",
            "created_at": 1234567890,
            "model": body["model"],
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
            "usage": {"input_tokens": 123, "output_tokens": 21, "total_tokens": 144},
        },
    )


with patch.object(httpx2.AsyncHTTPTransport, "handle_async_request", respond):
    runpy.run_path("entrypoint.py", run_name="__main__")
