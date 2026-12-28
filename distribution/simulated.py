"""Test-only inference transport for the published catalog. Never copied into the image."""

import json
import os
import runpy
from unittest.mock import patch

import httpx2


async def respond(
    transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
) -> httpx2.Response:
    body = json.loads(request.content)
    local = os.getenv("CWE_MCP_PROVIDER") == "omlx"
    if local:
        assert not os.getenv("OPENAI_API_KEY")
        assert request.url.host == "host.docker.internal"
        assert request.headers["Authorization"] == "Bearer private-local-marker"
    else:
        assert request.url.host == "api.openai.com"
        assert (
            request.headers["Authorization"] == f"Bearer {os.environ['OPENAI_API_KEY']}"
        )
    if request.url.path == "/v1/embeddings":
        assert body["model"] == ("Mac/embed" if local else "text-embedding-3-small")
        assert 1 <= len(body["input"]) <= 32
        rows = []
        for i, text in enumerate(body["input"]):
            # Match both candidates for the synthetic queries, unlike BM25.
            hit = (not local and len(body["input"]) == 1) or text.startswith(
                (
                    "Insertion of Sensitive Information into Log File\n",
                    "Logging of Excessive Data\n",
                    "Instruct:",
                )
            )
            vector = [float(hit), float(not hit)] + [0.0] * (1022 if local else 1534)
            rows.append({"object": "embedding", "index": i, "embedding": vector})
        return httpx2.Response(
            200,
            json={
                "object": "list",
                "model": body["model"],
                "data": rows,
                "usage": {"prompt_tokens": 10, "total_tokens": 10},
            },
        )
    assert request.url.path == "/v1/responses" and body["model"] == (
        "Mac/chat" if local else "gpt-5.4-mini"
    )
    report = json.loads(body["input"][0]["content"])
    if report["candidates"]:
        assert "private-report" in report["description"]
        assert {532, 779} <= {c["id"] for c in report["candidates"]}
    else:
        assert body["store"] is False and body["text"]["format"]["strict"]
    if report["description"].endswith("private-failure"):
        return httpx2.Response(503, text="private-provider-response")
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
    if not report["candidates"]:
        output = json.dumps({"ranked": [], "missing_evidence": "Which check failed?"})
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
