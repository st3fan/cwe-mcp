import asyncio
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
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
        "CWE_MCP_REASONING_MODEL": "gpt-5.4",
        "CWE_MCP_REASONING_PRICING_DATE": "2026-12-26",
        "CWE_MCP_REASONING_INPUT_USD_PER_MILLION": "1",
        "CWE_MCP_REASONING_OUTPUT_USD_PER_MILLION": "3",
        "CWE_MCP_REASONING_MAX_USD": "0.05",
    }


async def check_lookup(client: Client) -> None:
    tools = {tool.name: tool for tool in (await client.list_tools()).tools}
    assert set(tools) == {"get_cwe", "search_cwe", "classify_vulnerability"}
    assert tools["get_cwe"].input_schema["required"] == ["identifier"]
    schema = tools["classify_vulnerability"].input_schema
    assert set(schema["required"]) == {"description", "live"}
    assert schema["properties"]["live"]["const"] is True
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
    await check_cancellation(
        client, root, "search_cwe", {"query": "private wait", "mode": "semantic"}
    )
    assert not (
        await client.call_tool("search_cwe", {"query": "recovered", "mode": "hybrid"})
    ).is_error
    assert calls.read_text().splitlines() == ["embedding"] * 5


async def check_cancellation(
    client: Client, root: Path, tool: str, arguments: dict[str, object]
) -> None:
    task = asyncio.create_task(client.call_tool(tool, arguments))
    async with asyncio.timeout(5):
        while not (root / "started").exists():
            await asyncio.sleep(0.02)
        denied = await client.call_tool(
            "search_cwe", {"query": "blocked", "mode": "hybrid"}
        )
        assert denied.is_error and "busy" in denied.model_dump_json()
        denied = await client.call_tool(
            "classify_vulnerability", {"description": "blocked", "live": True}
        )
        assert denied.is_error and "busy" in denied.model_dump_json()
        assert not (await client.call_tool("get_cwe", {"identifier": "2"})).is_error
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        while not (root / "cancelled").exists():
            await asyncio.sleep(0.02)
    (root / "started").unlink()
    (root / "cancelled").unlink()


async def check_classification(client: Client, root: Path) -> None:
    tool = "classify_vulnerability"
    calls = root / "calls"
    before = calls.read_bytes()
    invalid: list[dict[str, object]] = [
        {},
        {"live": False},
        {"live": 1},
        {"live": "true"},
        {"live": True, "model": "private"},
        {"live": True, "context": " "},
        {"live": True, "context": "é" * 2045},
    ]
    for args in invalid:
        failed = await client.call_tool(tool, {"description": "private", **args})
        assert failed.is_error and "private" not in failed.model_dump_json()
        assert calls.read_bytes() == before, args
    empty = await client.call_tool(tool, {"description": "CWE-4", "live": True})
    assert empty.structured_content == {
        "catalog_version": "5.1",
        "outcome": "no_candidates",
    }
    assert calls.read_bytes() == before
    for description, code in [
        ("private failure", "retrieval_failure"),
        ("private reasoning failure", "provider_failure"),
        ("private invalid", "invalid_output"),
        ("private over budget", "limit_reached"),
    ]:
        failed = await client.call_tool(
            tool,
            {
                "description": description,
                "live": True,
                "context": None if code == "retrieval_failure" else "XYZ",
            },
        )
        assert failed.is_error and code in failed.model_dump_json()
        assert "private" not in failed.model_dump_json()
    for description in ("private wait", "private reasoning wait"):
        await check_cancellation(
            client, root, tool, {"description": description, "live": True}
        )
    unclear = await client.call_tool(
        tool, {"description": "private unclear", "live": True}
    )
    assert unclear.structured_content == {
        "outcome": "abstained",
        "catalog_version": "5.1",
        "missing_evidence": "Which check failed?",
    }
    answer = await client.call_tool(
        tool, {"description": "private report", "context": "XYZ", "live": True}
    )
    data = answer.structured_content
    assert data and data["outcome"] == "answered" and data["catalog_version"] == "5.1"
    assert [(item["id"], item["role"]) for item in data["ranked"]] == [
        (2, "primary"),
        (1, "alternative"),
    ]
    for item in data["ranked"]:
        lookup = CATALOG.lookup(item["id"])
        assert (
            lookup and item["url"] == lookup.url and item["name"] == lookup.record.name
        )
    assert data["ranked"][1]["review_justification"]
    before = calls.read_bytes()
    report = {"description": "private report", "context": "XYZ"}
    assert (await client.call_tool(tool, {**report, "live": False})).is_error
    repeat = await client.call_tool(tool, {**report, "live": True})
    assert repeat.structured_content == data
    repeat = await client.call_tool(
        tool, {"description": "private unclear", "live": True}
    )
    assert repeat.structured_content == unclear.structured_content
    assert calls.read_bytes() == before
    for changed in (
        {**report, "context": "XYZ!"},
        {"description": "private report\nXYZ"},
    ):
        assert not (await client.call_tool(tool, {**changed, "live": True})).is_error
    assert calls.read_bytes() == before + b"embedding\nreasoning\n" * 2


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
            await check_classification(client, tmp_path)

    asyncio.run(exercise())
    assert "private" not in capfd.readouterr().err


@pytest.mark.parametrize(
    "embedding,reasoning,first,second",
    [
        ("", "", "OK", "OK"),
        ("503", "404", "HTTP 503", "HTTP 404"),
        ("short", "", "incompatible embedding dimensions", "OK"),
        ("", "malformed", "OK", "invalid"),
        ("connection", "timeout", "connection failure", "timeout"),
    ],
)
def test_startup_model_checks(
    tmp_path: Path,
    environment: dict[str, str],
    embedding: str,
    reasoning: str,
    first: str,
    second: str,
) -> None:
    environment.update(
        CWE_MCP_CHECK_MODELS_ON_STARTUP="true",
        CWE_MCP_EMBEDDING_RETRIES="2",
        CWE_MCP_REASONING_RETRIES="2",
        CWE_MCP_REASONING_TIMEOUT_SECONDS="1" if reasoning == "timeout" else "30",
        TEST_EMBEDDING=embedding,
        TEST_REASONING=reasoning,
    )
    result = subprocess.run(
        [sys.executable, SIMULATOR, "serve"],
        env=environment,
        input="",
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    logs = result.stderr
    assert not result.stdout and "private" not in logs and "Traceback" not in logs
    assert logs.startswith("INFO Starting cwe-mcp") and "reused" in logs
    assert "Transport: stdio" in logs and "gpt-5.4" in logs
    assert f"Embedding check: {first}" in logs and f"Reasoning check: {second}" in logs
    assert (tmp_path / "calls").read_text().splitlines() == ["embedding", "reasoning"]
    assert (result.returncode == 0) == (not embedding and not reasoning)
    assert ("Startup checks completed" in logs) == (result.returncode == 0)
    if result.returncode:
        assert logs.splitlines()[-1].startswith("ERROR Startup failed: model checks")


def test_startup_checks_before_build_and_after_failure(
    tmp_path: Path, environment: dict[str, str]
) -> None:
    cache = tmp_path / "cache"
    environment.update(
        CWE_MCP_INDEX_DIR=str(cache / "new"),
        CWE_MCP_INDEX_ON_STARTUP="true",
        CWE_MCP_CHECK_MODELS_ON_STARTUP="true",
    )
    calls = tmp_path / "calls"

    def start(**settings: str) -> str:
        calls.unlink(missing_ok=True)
        result = subprocess.run(
            [sys.executable, SIMULATOR, "serve"],
            env=environment | settings,
            input="",
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert result.returncode == 1 and not result.stdout
        assert "private" not in result.stderr and "Traceback" not in result.stderr
        return result.stderr

    probes = ["embedding", "reasoning"]
    assert "Reasoning check: HTTP 404" in start(TEST_REASONING="404")
    assert calls.read_text().splitlines() == probes and not cache.exists()
    failed = start(TEST_BUILD="503")
    assert calls.read_text().splitlines() == [*probes, "embedding"]
    assert "Index build failed: HTTP 503 during embedding batch 1/1" in failed
    assert all(b"private" not in p.read_bytes() for p in cache.iterdir())
    for failure in ("", "401"):
        logs = start(TEST_EMBEDDING=failure)
        assert calls.read_text().splitlines() == probes
        assert ("Embedding check: HTTP 401" in logs) == bool(failure)
        assert logs.index("Reasoning check: OK") < logs.index(
            "Previous index build failed: HTTP 503 during embedding batch 1/1"
        )
        assert "No build attempted" in logs
        assert (
            "docker compose run --rm cwe-mcp index build --version 5.1 --mode hybrid --live"
            in logs
        )
    assert "HTTP 503" in start(CWE_MCP_CHECK_MODELS_ON_STARTUP="false")
    assert not calls.exists()


def test_startup_redacts_credential_in_model_id(
    tmp_path: Path, environment: dict[str, str]
) -> None:
    environment["CWE_MCP_REASONING_MODEL"] = environment["OPENAI_API_KEY"]
    result = subprocess.run(
        [sys.executable, SIMULATOR, "serve"],
        env=environment,
        input="",
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    assert not result.stdout and "private" not in result.stderr
    assert "Reasoning model: [redacted]" in result.stderr
    assert "Model checks skipped" in result.stderr and not (tmp_path / "calls").exists()


def test_stdio_rejects_oversize_and_corruption(
    tmp_path: Path, environment: dict[str, str]
) -> None:
    for error in ("limit_reached", "message size", "collection", "catalog"):
        settings = environment.copy()
        if error == "limit_reached":
            settings["CWE_MCP_REASONING_MAX_USD"] = "0.001"
        if error == "collection":
            (tmp_path / "hybrid/vectors.f32").unlink()
        if error == "catalog":
            (tmp_path / "5.1/entries.jsonl").write_text("private-text")
        result = subprocess.run(
            [CLI, "serve"],
            env=settings,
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
def web_enabled() -> bool:
    return True


@pytest.fixture
def expected_stderr() -> list[bytes]:
    return []


@pytest.fixture
def endpoint(
    environment: dict[str, str], web_enabled: bool, expected_stderr: list[bytes]
) -> Iterator[str]:
    with http_server(environment, web_enabled, expected_stderr) as url:
        yield url


@contextmanager
def http_server(
    environment: dict[str, str], web_enabled: bool, expected_stderr: list[bytes]
) -> Iterator[str]:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    environment.update(
        CWE_MCP_TRANSPORT="http",
        CWE_MCP_HTTP_PORT=str(port),
        CWE_MCP_BEARER_TOKEN=TOKEN,
        CWE_MCP_WEB_ENABLED=str(web_enabled),
        CWE_MCP_HTTP_ALLOWED_HOSTS='["127.0.0.1", "web.example"]',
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
            startup, done, runtime = stderr.partition(
                b"INFO Startup checks completed\n"
            )
            assert not stdout and done and runtime.splitlines() == expected_stderr, (
                stderr
            )
            assert b"private" not in startup and b"web.example" not in startup
            assert f"HTTP port={port}".encode() in startup
            assert b"Model checks skipped" in startup


@pytest.mark.parametrize(
    "name,value,hint",
    [
        ("BEARER_TOKEN", None, "required"),
        ("BEARER_TOKEN", "private-fake-key", "distinct"),
        ("HTTP_ALLOWED_HOSTS", "private.example", "JSON array"),
        ("HTTP_ALLOWED_HOSTS", '["https://private.example"]', "scheme"),
        ("HTTP_ALLOWED_ORIGINS", '["https://private.example/secret"]', "path"),
        ("WEB_ENABLED", "private-invalid", "true or false"),
        ("WEB_CONCURRENCY", "", "1 to 16"),
        ("WEB_MAX_PER_DAY", "0", "1 to 100000"),
        ("TOOL_CONCURRENCY", "129", "1 to 128"),
        ("CLASSIFICATION_CACHE_ENABLED", "private-invalid", "true or false"),
        ("CHECK_MODELS_ON_STARTUP", "private-invalid", "true or false"),
    ],
)
def test_http_rejects_invalid_settings(
    environment: dict[str, str], tmp_path: Path, name: str, value: str | None, hint: str
) -> None:
    environment.update(
        CWE_MCP_TRANSPORT="http",
        CWE_MCP_WEB_ENABLED="true",
        CWE_MCP_INDEX_ON_STARTUP="true",
        CWE_MCP_INDEX_DIR=str(tmp_path / "cold"),
    )
    key = f"CWE_MCP_{name}"
    if value is not None:
        environment["CWE_MCP_BEARER_TOKEN"] = TOKEN
        environment[key] = value
    result = subprocess.run(
        [sys.executable, SIMULATOR, "serve"],
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode and not result.stdout
    assert (
        result.stderr.splitlines()[-1].startswith(key + ":") and hint in result.stderr
    )
    assert "private" not in result.stderr and "Traceback" not in result.stderr
    assert not (tmp_path / "calls").exists()


@pytest.mark.parametrize("web_enabled", [False, True])
def test_http(endpoint: str, tmp_path: Path, web_enabled: bool) -> None:
    async def exercise() -> None:
        async with Client(endpoint + "/mcp", auth=BearerAuth(TOKEN)) as client:
            await check_lookup(client)
            await check_search(client, tmp_path)
            await check_classification(client, tmp_path)
        async with Client(
            endpoint + "/mcp", auth=BearerAuth(TOKEN), mode="legacy"
        ) as client:
            await check_lookup(client)

    with httpx.Client(base_url=endpoint, trust_env=False) as http:
        if not web_enabled:
            for method in ("GET", "POST"):
                assert http.request(method, "/").status_code == 401
                assert http.request(method, "/", headers=[AUTH]).status_code == 404
        for method in ("initialize", "tools/list", "tools/call"):
            for auth in ({}, {"Authorization": "Bearer private"}):
                message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}
                assert http.post("/mcp", headers=auth, json=message).status_code == 401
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


def test_public_form(
    endpoint: str, tmp_path: Path, expected_stderr: list[bytes]
) -> None:
    calls = tmp_path / "calls"
    origin = ("Origin", endpoint)
    with httpx.Client(base_url=endpoint, trust_env=False) as http:
        page = http.get("/")
        assert page.status_code == 200 and "OpenAI" in page.text
        assert (
            "private" not in page.text and page.headers["cache-control"] == "no-store"
        )
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        assert http.get("/", headers={"Host": "unknown.example"}).status_code == 403
        assert http.options("/").status_code == 401
        for headers in [
            [],
            [origin, origin],
            [("Origin", "null")],
            [("Origin", "https://client.example")],
            [("Host", "web.example"), ("Origin", "http://web.example")],
        ]:
            assert (
                http.post(
                    "/", headers=headers, data={"description": "private"}
                ).status_code
                == 403
            )
        http.headers["Origin"] = endpoint
        assert http.post("/", json={"description": "private"}).status_code == 415
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        for body in (
            "description=",
            "description=+",
            "description=%FF",
            "description=%ZZ",
            "description=private%00",
            "description=a&description=b",
            "other=private",
        ):
            assert http.post("/", headers=form, content=body).status_code == 400
        assert http.post("/", data={"description": "é" * 2048 + "a"}).status_code == 400
        chunk = b"x" * 8192
        for content in (chunk * 2 + b"!", iter([chunk, chunk, b"!"])):
            assert http.post("/", headers=form, content=content).status_code == 413
        assert not calls.exists()

        answer = http.post(
            "/",
            data={"description": "private markup XYZ"},
            headers={"Host": "web.example", "Origin": "https://web.example"},
        )
        assert answer.status_code == 200 and "private" not in answer.text
        assert "&lt;script&gt;" in answer.text and "<script>" not in answer.text
        assert "CWE-2: Second" in answer.text and "Coexisting weakness" in answer.text
        assert "https://cwe.mitre.org/data/definitions/1.html" in answer.text
        assert "The context supports the variant." in answer.text
        for text, expected in [
            ("private unclear", "Which check failed?"),
            ("CWE-4", "No eligible matches"),
            ("é" * 2046 + " XYZ", "Alternative"),
        ]:
            response = http.post("/", data={"description": text})
            assert response.status_code == 200 and expected in response.text
        failed = http.post("/", data={"description": "private failure"})
        assert failed.status_code == 502 and not failed.content
        expected_stderr.append(b"Web classification failed: retrieval_failure.")
        before = calls.read_bytes()
        limited = http.post("/", data={"description": "private"})
        assert (
            limited.status_code == 429
            and 0 < int(limited.headers["Retry-After"]) <= 600
        )
        assert calls.read_bytes() == before


@pytest.mark.parametrize("enabled", [True, False])
def test_classification_cache(
    enabled: bool, environment: dict[str, str], tmp_path: Path
) -> None:
    if not enabled:
        environment["CWE_MCP_CLASSIFICATION_CACHE_ENABLED"] = "false"
    environment["CWE_MCP_WEB_MAX_PER_10_MINUTES"] = "2"
    calls = tmp_path / "calls"
    report = {"description": "private report XYZ"}

    async def exercise(endpoint: str) -> None:
        async with Client(endpoint + "/mcp", auth=BearerAuth(TOKEN)) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
            notice = tools["classify_vulnerability"].description or ""
            assert ("in memory" in notice) == enabled
            for _ in range(2):
                answer = await client.call_tool(
                    "classify_vulnerability", {**report, "live": True}
                )
                assert not answer.is_error
        expected = b"embedding\nreasoning\n" * (1 if enabled else 2)
        assert calls.read_bytes() == expected
        async with httpx.AsyncClient(
            base_url=endpoint, headers={"Origin": endpoint}, trust_env=False
        ) as http:
            assert ("in memory" in (await http.get("/")).text) == enabled
            first = await http.post("/", data=report)
            assert first.status_code == 200
            assert calls.read_bytes() == expected + b"embedding\nreasoning\n"
            assert (await http.post("/", data=report)).content == first.content
            assert (await http.post("/", data=report)).status_code == 429
            assert calls.read_bytes() == expected * 2

    with http_server(environment, True, []) as url:
        asyncio.run(exercise(url))


def test_web_reasoning_failures(endpoint: str, expected_stderr: list[bytes]) -> None:
    with httpx.Client(
        base_url=endpoint, headers={"Origin": endpoint}, trust_env=False
    ) as http:
        for description, category in [
            ("private reasoning failure", "provider_failure"),
            ("private invalid", "invalid_output"),
            ("private over budget", "limit_reached"),
        ]:
            failed = http.post("/", data={"description": description})
            assert failed.status_code == 502 and not failed.content
            expected_stderr.append(f"Web classification failed: {category}.".encode())


def test_web_disconnect_frees_shared_capacity(endpoint: str, tmp_path: Path) -> None:
    async def exercise() -> None:
        async with (
            Client(endpoint + "/mcp", auth=BearerAuth(TOKEN)) as client,
            httpx.AsyncClient(
                base_url=endpoint, headers={"Origin": endpoint}, trust_env=False
            ) as http,
            asyncio.timeout(10),
        ):
            pending = asyncio.create_task(
                http.post("/", data={"description": "private wait"})
            )
            while not (tmp_path / "started").exists():
                await asyncio.sleep(0.02)
            assert (
                await http.post("/", data={"description": "private"})
            ).status_code == 503
            blocked = await client.call_tool(
                "search_cwe", {"mode": "hybrid", "query": "blocked"}
            )
            assert blocked.is_error and "busy" in blocked.model_dump_json()
            assert not (await client.call_tool("get_cwe", {"identifier": "1"})).is_error
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            while not (tmp_path / "cancelled").exists():
                await asyncio.sleep(0.02)
            assert (
                await http.post("/", data={"description": "private report XYZ"})
            ).status_code == 200

    asyncio.run(exercise())
