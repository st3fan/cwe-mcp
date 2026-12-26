import asyncio
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import numpy as np
import pytest
from mcp import Client
from mcp.client.oauth import BearerAuth
from mcp.client.stdio import StdioServerParameters

from cwe_mcp.catalog_store import _publish
from cwe_mcp.catalog_xml import parse_catalog
from cwe_mcp.index import Corpus, publish

CLI = str(Path(sys.executable).with_name("cwe-mcp"))
SIMULATOR = str(Path(__file__).parent / "fixtures/mcp_server.py")
CATALOG = parse_catalog((Path(__file__).parent / "fixtures/catalog.xml").read_bytes())


@pytest.fixture
def environment(tmp_path: Path) -> dict[str, str]:
    _publish(tmp_path, CATALOG)
    publish(
        Corpus.read(tmp_path / "5.1"),
        tmp_path / "hybrid",
        np.eye(6, 1536, dtype=np.float32),
    )
    return {
        "CWE_MCP_CATALOG_DIR": str(tmp_path),
        "CWE_MCP_INDEX_DIR": str(tmp_path / "hybrid"),
        "OPENAI_API_KEY": "private-fake-key",
        "CWE_MCP_EMBEDDING_PRICING_DATE": "2026-12-26",
        "CWE_MCP_EMBEDDING_USD_PER_MILLION": "1",
        "CWE_MCP_EMBEDDING_MAX_USD": "0.01",
    }


async def check_lookup(client: Client) -> None:
    tools = {tool.name: tool for tool in (await client.list_tools()).tools}
    assert set(tools) == {"get_cwe", "search_cwe"}
    assert tools["get_cwe"].input_schema["required"] == ["identifier"]
    assert all(tool.output_schema for tool in tools.values())
    expected = CATALOG.lookup(1)
    assert expected
    for identifier in ("1", "cwe-1"):
        result = await client.call_tool("get_cwe", {"identifier": identifier})
        assert not result.is_error
        assert result.structured_content == expected.model_dump(mode="json")
    invalid: list[tuple[dict[str, object], str]] = [
        ({"identifier": "999"}, "Unknown CWE"),
        ({"identifier": "private-text"}, "Expected a CWE"),
        ({"identifier": ["private-text"]}, "Invalid arguments"),
        ({"identifier": "1", "private-text": True}, "Invalid arguments"),
    ]
    for arguments, message in invalid:
        result = await client.call_tool("get_cwe", arguments)
        assert result.is_error and message in result.model_dump_json()
        assert "private-text" not in result.model_dump_json()


async def check_search(client: Client, root: Path) -> None:
    calls = root / "calls"
    for args, ids in [
        ({"query": "XYZ"}, [1]),
        ({"query": "CWE-3", "mode": "hybrid"}, [3]),
        ({"query": "zxqvtyzz"}, []),
    ]:
        result = await client.call_tool("search_cwe", args)
        assert (
            result.structured_content
            and [hit["id"] for hit in result.structured_content["hits"]] == ids
        )
    invalid: list[dict[str, object]] = [
        {"query": "private", "mode": "expanded"},
        {"query": "private", "limit": 51},
        {"query": "private", "limit": "1"},
        {"query": "é" * 2049},
    ]
    for arguments in invalid:
        failed = await client.call_tool("search_cwe", arguments)
        assert failed.is_error and "private" not in failed.model_dump_json()
    assert not calls.exists()
    for mode in ("semantic", "hybrid"):
        result = await client.call_tool(
            "search_cwe", {"query": "orchid", "mode": mode, "limit": 1}
        )
        assert (
            result.structured_content
            and result.structured_content["hits"][0]["id"] == 2
        )
    failed = await client.call_tool(
        "search_cwe", {"query": "private failure", "mode": "hybrid"}
    )
    assert failed.is_error and "provider_failure" in failed.model_dump_json()
    assert "private" not in failed.model_dump_json()
    task = asyncio.create_task(
        client.call_tool("search_cwe", {"query": "private wait", "mode": "semantic"})
    )
    async with asyncio.timeout(5):
        while not (root / "started").exists():
            await asyncio.sleep(0.02)
        denied = await client.call_tool(
            "search_cwe", {"query": "blocked", "mode": "hybrid"}
        )
        assert denied.is_error and "busy" in denied.model_dump_json()
        assert not (await client.call_tool("get_cwe", {"identifier": "2"})).is_error
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        while not (root / "cancelled").exists():
            await asyncio.sleep(0.02)
    assert not (
        await client.call_tool("search_cwe", {"query": "recovered", "mode": "hybrid"})
    ).is_error
    assert calls.read_text().splitlines() == ["embedding"] * 5


def test_stdio(
    tmp_path: Path, environment: dict[str, str], capfd: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").write_text("FASTMCP_LOG_LEVEL=invalid\n")

    async def exercise() -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=[SIMULATOR, "serve"],
            env=environment,
            cwd=tmp_path,
        )
        async with Client(params, read_timeout_seconds=15) as client:
            await check_lookup(client)
            await check_search(client, tmp_path)

    asyncio.run(exercise())
    assert "private-text" not in capfd.readouterr().err


def test_stdio_rejects_oversize_and_corruption(
    tmp_path: Path, environment: dict[str, str]
) -> None:
    for error in ("message size", "collection", "catalog"):
        if error == "collection":
            (tmp_path / "hybrid/vectors.f32").unlink()
        if error == "catalog":
            (tmp_path / "5.1/entries.jsonl").write_text("private-text")
        result = subprocess.run(
            [CLI, "serve"],
            env=environment,
            check=False,
            input="private-text" * 6000,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert result.returncode and not result.stdout and error in result.stderr
        assert "private-text" not in result.stderr


TOKEN = "private-test-token"
AUTH = ("Authorization", f"Bearer {TOKEN}")


@pytest.fixture
def endpoint(environment: dict[str, str]) -> Iterator[str]:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    environment.update(
        CWE_MCP_TRANSPORT="http",
        CWE_MCP_HTTP_PORT=str(port),
        CWE_MCP_BEARER_TOKEN=TOKEN,
        CWE_MCP_HTTP_ALLOWED_ORIGINS='["https://client.example"]',
    )
    with subprocess.Popen(
        [sys.executable, SIMULATOR, "serve"],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            with httpx.Client(trust_env=False) as http:
                deadline = time.monotonic() + 20
                while proc.poll() is None and time.monotonic() < deadline:
                    try:
                        response = http.get(url + "/healthz", headers=[AUTH])
                    except httpx.ConnectError:
                        time.sleep(0.05)
                        continue
                    assert response.status_code == 200 and response.text == "ready"
                    break
                else:
                    pytest.fail("HTTP server never became ready")
            yield url
        finally:
            proc.terminate()
            stdout, stderr = proc.communicate(timeout=10)
            assert not stdout and b"private" not in stderr, stderr


def test_http_requires_token(environment: dict[str, str]) -> None:
    result = subprocess.run(
        [CLI, "serve"],
        env=environment | {"CWE_MCP_TRANSPORT": "http"},
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode and "CWE_MCP_BEARER_TOKEN" in result.stderr


def test_http(endpoint: str, tmp_path: Path) -> None:
    async def exercise() -> None:
        async with Client(endpoint + "/mcp", auth=BearerAuth(TOKEN)) as client:
            await check_lookup(client)
            await check_search(client, tmp_path)
        async with Client(
            endpoint + "/mcp", auth=BearerAuth(TOKEN), mode="legacy"
        ) as client:
            await check_lookup(client)

    with httpx.Client(base_url=endpoint, trust_env=False) as http:
        for path in (
            "/healthz",
            "/mcp",
            "/mcp/",
            "/.well-known/oauth-protected-resource",
        ):
            for method in ("GET", "POST", "DELETE", "OPTIONS"):
                denied = http.request(method, path)
                assert (
                    denied.status_code == 401
                    and denied.headers["www-authenticate"] == "Bearer"
                )
        for value in ("Basic private", "Bearer private", "Bearer"):
            assert (
                http.post("/mcp", headers={"Authorization": value}).status_code == 401
            )
        assert http.post("/mcp", headers=[AUTH, AUTH]).status_code == 401
        origin = ("Origin", "https://client.example")
        for headers in [
            [("Host", "untrusted.example")],
            [origin, origin],
            [("Origin", "null")],
            [("Origin", origin[1] + ".net")],
        ]:
            assert http.post("/mcp", headers=[AUTH, *headers]).status_code == 403
        assert http.get("/healthz", headers=[AUTH, origin]).status_code == 200
        chunk = b"a" * 32768
        for content in (chunk * 2 + b"x", iter([chunk, chunk, b"x"])):
            assert http.post("/mcp", headers=[AUTH], content=content).status_code == 413
    asyncio.run(exercise())
