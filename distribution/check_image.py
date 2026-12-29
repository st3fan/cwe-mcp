"""Exercise the locally built image with fake credentials and the real bundle."""

import asyncio
import json
import os
import re
import subprocess
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import httpx
from mcp import Client
from mcp.client.oauth import BearerAuth
from mcp.client.stdio import StdioServerParameters

IMAGE = "cwe-mcp:test"
URL = "http://127.0.0.1:8000"
KEY = "private-key-marker"
TOKEN = "private-bearer-marker"
SECRETS = {"OPENAI_API_KEY": KEY, "CWE_MCP_BEARER_TOKEN": TOKEN}
OMLX = {
    "CWE_MCP_PROVIDER": "omlx",
    "OMLX_API_KEY": "private-local-marker",
    "OMLX_BASE_URL": "http://host.docker.internal:8001/v1",
    "CWE_MCP_EMBEDDING_MODEL": "Mac/embed",
    "CWE_MCP_CLASSIFICATION_MODEL": "Mac/chat",
    "CWE_MCP_WEB_ENABLED": "true",
    "CWE_MCP_WEB_MAX_PER_DAY": "2",
}
REPORT = "The audit log stores plaintext passwords for every successful login. private-report"
MODEL = {"CWE_MCP_CLASSIFICATION_MODEL": "custom-model"}
PROXY = {"CWE_MCP_HTTP_ALLOWED_HOSTS": '["cwe.example.org","127.0.0.1:8000"]'}
PROJECT = f"cwe-check-{os.getpid()}"
CACHE = f"{PROJECT}_cwe-index:/index:ro"
COMPOSE = ["compose", "--env-file", "/dev/null", "-f", "compose.yaml"]
SERVER_COMPOSE = [*COMPOSE, "-p", PROJECT]


def docker(*args: str, env: dict[str, str] | None = None, fails: bool = False) -> str:
    result = subprocess.run(
        ["docker", *args],
        env={
            "PATH": os.environ["PATH"],
            "HOME": os.environ["HOME"],
            "CWE_MCP_IMAGE": IMAGE,
            **(env or {}),
        },
        check=False,
        text=True,
        capture_output=True,
        timeout=60,
    )
    output = result.stdout + result.stderr
    if "private-" in output:
        raise AssertionError("Private marker leaked in Docker output")
    if bool(result.returncode) != fails:
        raise AssertionError(f"Unexpected docker {args[0]} result: {output}")
    return (output if fails or args[0] == "logs" else result.stdout).strip()


def forward(env: dict[str, str]) -> list[str]:
    return [part for name in env for part in ("-e", name)]


def rejected(env: dict[str, str], message: str, *options: str) -> None:
    output = docker(
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        *options,
        *forward(env),
        IMAGE,
        env=env,
        fails=True,
    )
    assert message in output, output


@contextmanager
def composed(env: dict[str, str], *, simulated: bool = False) -> Iterator[str]:
    command = SERVER_COMPOSE + (
        ["-f", "distribution/compose.simulated.yaml"] if simulated else []
    )
    if "OMLX_API_KEY" in env:
        command += ["-f", "compose.omlx.yaml"]
    if not simulated:
        env = env | {"CWE_MCP_INDEX_ACCESS": "ro"}
    try:
        docker(
            *command,
            "up",
            "-d",
            "--pull",
            "never",
            "--wait",
            "--wait-timeout",
            "45",
            env=env,
        )
        container = docker(*command, "ps", "-q", "cwe-mcp", env=env)
        assert docker("port", container, "8000/tcp") == "127.0.0.1:8000"
        assert (
            docker("inspect", "-f", "{{.HostConfig.ReadonlyRootfs}}", container)
            == "true"
        )
        yield container
        docker(*command, "stop", env=env)
        assert docker("wait", container) in ("0", "143")
    finally:
        try:
            docker(*command, "logs", env=env)
        finally:
            docker(*command, "down", env=env)


@contextmanager
def running(
    env: dict[str, str], *, healthy: bool = True, simulated: bool = False
) -> Iterator[str]:
    options = []
    if simulated:
        fixture = Path(__file__).with_name("simulated.py").resolve()
        options = ["-v", f"{fixture}:/simulated.py:ro", "--entrypoint=python"]
    container = docker(
        "run",
        "-d",
        "--read-only",
        "-p",
        "127.0.0.1:8000:8000",
        "--add-host=api.openai.com:127.0.0.1",
        "-v",
        CACHE,
        "--health-interval=1s",
        "--health-start-period=1s",
        "--health-retries=10",
        *options,
        *forward(env),
        IMAGE,
        *(["/simulated.py", "serve"] if simulated else []),
        env=env,
    )
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            state = json.loads(docker("inspect", "-f", "{{json .State}}", container))
            assert state["Running"], docker("logs", container)
            health = state["Health"]
            if health["Status"] != "starting":
                break
            time.sleep(0.5)
        assert health["Status"] == ("healthy" if healthy else "unhealthy"), health
        assert health["Log"] and all(log["Output"] == "" for log in health["Log"])
        docker("top", container, "-eo", "pid,args")
        yield container
        docker("stop", "-t", "10", container)
        assert docker("wait", container) in ("0", "143")
    finally:
        try:
            docker("logs", container)
        finally:
            docker("rm", "-f", container)


async def lookup(client: Client) -> None:
    result = await client.call_tool("get_cwe", {"identifier": "532"})
    data = result.structured_content
    assert data and data["version"] == "5.1" and data["eligibility"] == "eligible"
    assert data["url"] == "https://cwe.mitre.org/data/definitions/532.html"
    assert data["record"]["name"] == "Insertion of Sensitive Information into Log File"


async def check_http() -> None:
    async with httpx.AsyncClient(base_url=URL, trust_env=False) as http:
        for path in ("/", "/healthz", "/mcp"):
            assert (await http.get(path)).status_code == 401
        assert (
            await http.post("/", headers={"Origin": URL}, data={"description": REPORT})
        ).status_code == 401
        assert (await http.post("/mcp", content="private-input")).status_code == 401
        http.headers["Authorization"] = f"Bearer {TOKEN}"
        assert (await http.get("/")).status_code == 404
        for headers in (
            {"Host": "untrusted.example"},
            {"Origin": "https://untrusted.example"},
        ):
            assert (await http.get("/healthz", headers=headers)).status_code == 403
        for host in ("127.0.0.1:8000", "cwe.example.org"):
            response = await http.get("/healthz", headers={"Host": host})
            assert response.status_code == 200 and response.text == "ready"


async def check_web(
    container: str, destination: str = "OpenAI", *, warm: bool = False
) -> None:
    startup = docker("logs", container)
    assert startup.startswith("INFO Starting cwe-mcp")
    if revision := os.getenv("GITHUB_SHA"):
        assert f"git {revision[:12]}" in startup
    assert "host.docker.internal" not in startup
    if warm:
        assert "Model checks skipped (already passed for this pair)" in startup
        assert "Checking" not in startup and "reused, 1479 entries" in startup
    else:
        assert (
            "Embedding check: OK" in startup and "Classification check: OK" in startup
        )
        assert "built, 1479 entries" in startup
    assert startup.endswith("Startup checks completed")
    async with httpx.AsyncClient(base_url=URL, trust_env=False) as http:
        page = await http.get("/")
        assert (
            page.status_code == 200
            and destination in page.text
            and "private-" not in page.text
        )
        tag = os.getenv("GITHUB_REF_NAME", "")
        if os.getenv("GITHUB_EVENT_NAME") == "release" and re.fullmatch(
            r"v?[0-9]+\.[0-9]+\.[0-9]+", tag
        ):
            assert (
                f'"https://github.com/st3fan/cwe-mcp/releases/tag/{tag}"' in page.text
            )
            assert f"(v{tag.removeprefix('v')})" in page.text
        elif os.getenv("GITHUB_EVENT_NAME") in {"push", "pull_request"}:
            assert '"https://github.com/st3fan/cwe-mcp/releases"' in page.text
            assert "(develop)" in page.text
        for auth in ({}, {"Authorization": "Bearer wrong"}):
            assert (await http.get("/healthz", headers=auth)).status_code == 401
            assert (await http.post("/mcp", headers=auth)).status_code == 401
        http.headers["Origin"] = URL
        answer = await http.post("/", data={"description": REPORT})
        assert answer.status_code == 200 and "private-" not in answer.text
        assert answer.text.index("CWE-532:") < answer.text.index("CWE-779:")
        failed = await http.post("/", data={"description": REPORT + " private-failure"})
        assert failed.status_code == 502 and not failed.content
        limited = await http.post("/", data={"description": REPORT})
        assert limited.status_code == 429 and int(limited.headers["Retry-After"]) > 600
        assert (
            docker("logs", container)
            == startup + "\nWeb classification failed: provider_failure."
        )


async def check_stdio(env: dict[str, str]) -> None:
    env = env | {"CWE_MCP_TRANSPORT": "stdio"}
    params = StdioServerParameters(
        command="docker",
        args=[
            "run",
            "--rm",
            "-i",
            "--network=none",
            "--read-only",
            "--log-driver=none",
            "--no-healthcheck",
            "-v",
            CACHE,
            *forward(env),
            IMAGE,
        ],
        env=env,
    )
    async with Client(params, read_timeout_seconds=30) as client:
        await lookup(client)


async def check_tools(
    *, simulated: bool = False, stdio_container: str | None = None
) -> None:
    connection = Client(URL + "/mcp", auth=BearerAuth(TOKEN))
    if stdio_container:
        connection = Client(
            StdioServerParameters(
                command="docker",
                args=[
                    "exec",
                    "-i",
                    "-e",
                    "CWE_MCP_TRANSPORT=stdio",
                    stdio_container,
                    "python",
                    "/simulated.py",
                    "serve",
                ],
            ),
            read_timeout_seconds=30,
        )
    async with connection as client:
        await lookup(client)
        if not simulated:
            return
        if stdio_container:
            for tool in (await client.list_tools()).tools:
                if tool.name != "get_cwe":
                    assert (
                        tool.description
                        and "oMLX" in tool.description
                        and "OpenAI" not in tool.description
                    )
        for mode, expected in [
            ("keyword", [(23, ["keyword"]), (59, ["keyword"])]),
            ("hybrid", [(23, ["keyword"]), (532, ["semantic"])]),
        ]:
            result = await client.call_tool(
                "search_cwe",
                {"query": "zip slip archive traversal", "mode": mode, "limit": 2},
            )
            data = result.structured_content
            assert (
                data
                and [(hit["id"], hit["sources"]) for hit in data["hits"]] == expected
            )
        result = await client.call_tool(
            "classify_vulnerability",
            {"description": REPORT, "live": True},
        )
        data = result.structured_content
        assert (
            data and data["outcome"] == "answered" and data["catalog_version"] == "5.1"
        )
        assert [(item["id"], item["role"]) for item in data["ranked"]] == [
            (532, "primary"),
            (779, "alternative"),
        ]
        for item in data["ranked"]:
            assert (
                item["url"]
                == f"https://cwe.mitre.org/data/definitions/{item['id']}.html"
            )


def check_standalone() -> None:
    assert docker("run", "--rm", "--network=none", IMAGE, "--version").startswith(
        "cwe-mcp "
    )
    keyword = docker(
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--entrypoint=sh",
        IMAGE,
        "-ec",
        "echo 'zip slip archive traversal' | python entrypoint.py catalog search --limit 1",
    )
    assert json.loads(keyword)["hits"][0]["id"] == 23
    rejected(SECRETS | {"CWE_MCP_CHECK_MODELS_ON_STARTUP": "true"}, "writable cache")

    # Compose run publishes no ports. Keep its volume and teardown separate too.
    command = [*COMPOSE, "-p", f"{PROJECT}-invalid"]
    try:
        for env, message in [
            ({"CWE_MCP_BEARER_TOKEN": TOKEN}, "OPENAI_API_KEY"),
            ({"OPENAI_API_KEY": KEY}, "CWE_MCP_BEARER_TOKEN"),
            (SECRETS | {"CWE_MCP_BEARER_TOKEN": KEY}, "CWE_MCP_BEARER_TOKEN"),
            (
                SECRETS | {"CWE_MCP_CLASSIFICATION_MODEL": "bad model"},
                "configuration_error",
            ),
        ]:
            rejected(env, message)
            output = docker(
                *command, "run", "--rm", "-T", "cwe-mcp", env=env, fails=True
            )
            assert message in output, output
    finally:
        docker(*command, "down", "--volumes")


def check_servers() -> None:
    for launch in (composed, running):
        with launch(
            SECRETS
            | {
                "CWE_MCP_WEB_ENABLED": "true",
                "CWE_MCP_WEB_MAX_PER_DAY": "2",
                "CWE_MCP_CHECK_MODELS_ON_STARTUP": "true",
            },
            simulated=True,
        ) as container:
            asyncio.run(check_web(container, warm=launch is running))
            # Exhausting anonymous quota must not disable paid MCP tools.
            asyncio.run(check_tools(simulated=True))
        with launch(SECRETS) as container:
            assert docker("exec", container, "id", "-u") != "0"
            docker(
                "exec",
                container,
                "sh",
                "-ec",
                "test -r LICENSE && test -r NOTICES.txt && test ! -w data/5.1/entries.jsonl "
                "&& test ! -e data/indexes/5.1/vectors.f32 && test ! -w /index",
            )
            asyncio.run(check_tools())
        with launch(SECRETS | PROXY | MODEL):
            asyncio.run(check_http())

    with composed(
        SECRETS | OMLX | {"CWE_MCP_CHECK_MODELS_ON_STARTUP": "true"}, simulated=True
    ) as container:
        docker(
            "exec",
            container,
            "sh",
            "-ec",
            'test "$(find /index -name vectors.f32 | wc -l)" = 2',
        )
        # Prebuild the fixed directory used by 0.1.0 deployments.
        manual = docker(
            "exec",
            "-e",
            "CWE_MCP_INDEX_DIR=/index/5.1",
            container,
            "python",
            "/simulated.py",
            "index",
            "build",
            "--version",
            "5.1",
            "--mode",
            "hybrid",
            "--live",
        )
        assert json.loads(manual)["requests"] == 48
        asyncio.run(check_web(container, "oMLX"))
        asyncio.run(check_tools(simulated=True))
        asyncio.run(check_tools(simulated=True, stdio_container=container))


def check_unhealthy() -> None:
    with running(
        SECRETS | {"CWE_MCP_HTTP_ALLOWED_HOSTS": '["cwe.example.org"]'}, healthy=False
    ):
        pass


def check_restarts() -> None:
    asyncio.run(check_stdio({"OPENAI_API_KEY": KEY}))
    asyncio.run(check_stdio(OMLX))
    legacy = OMLX | {"CWE_MCP_INDEX_DIR": "/index/5.1"}
    asyncio.run(check_stdio(legacy))
    rejected(
        legacy
        | {"CWE_MCP_BEARER_TOKEN": TOKEN, "CWE_MCP_EMBEDDING_MODEL": "Mac/other"},
        "collection",
        "-v",
        CACHE,
    )


if __name__ == "__main__":
    try:
        with ThreadPoolExecutor(max_workers=1) as worker:
            standalone = worker.submit(check_standalone)
            check_servers()
            standalone.result()

            # All indexes are built. Both checks now mount the cache read-only.
            unhealthy = worker.submit(check_unhealthy)
            check_restarts()
            unhealthy.result()
    finally:
        docker(*SERVER_COMPOSE, "down", "--volumes")
