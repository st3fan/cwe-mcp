"""Exercise the locally built image with fake credentials and the real bundle."""

import asyncio
import json
import os
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx
from mcp import Client
from mcp.client.oauth import BearerAuth
from mcp.client.stdio import StdioServerParameters

IMAGE = "cwe-mcp:test"
URL = "http://127.0.0.1:8000"
KEY = "private-key-marker"
TOKEN = "private-bearer-marker"
SECRETS = {"OPENAI_API_KEY": KEY, "CWE_MCP_BEARER_TOKEN": TOKEN}
MODEL = {"CWE_MCP_REASONING_MODEL": "custom-model"}
RATES = {
    "CWE_MCP_REASONING_INPUT_USD_PER_MILLION": "0.5",
    "CWE_MCP_REASONING_OUTPUT_USD_PER_MILLION": "2",
}
PROXY = {"CWE_MCP_HTTP_ALLOWED_HOSTS": '["cwe.example.org","127.0.0.1:8000"]'}


def docker(*args: str, env: dict[str, str] | None = None, fails: bool = False) -> str:
    result = subprocess.run(
        ["docker", *args],
        env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], **(env or {})},
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=60,
    )
    if "private-" in result.stdout:
        raise AssertionError("Private marker leaked in Docker output")
    if bool(result.returncode) != fails:
        raise AssertionError(f"Unexpected docker {args[0]} result: {result.stdout}")
    return result.stdout.strip()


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
def running(env: dict[str, str], *, healthy: bool = True) -> Iterator[str]:
    container = docker(
        "run",
        "-d",
        "--read-only",
        "-p",
        "127.0.0.1:8000:8000",
        "--add-host=api.openai.com:127.0.0.1",
        "--health-interval=1s",
        "--health-start-period=1s",
        "--health-retries=10",
        *forward(env),
        IMAGE,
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


async def check_stdio() -> None:
    env = {"OPENAI_API_KEY": KEY, "CWE_MCP_TRANSPORT": "stdio"}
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
            *forward(env),
            IMAGE,
        ],
        env=env,
    )
    async with Client(params, read_timeout_seconds=30) as client:
        await lookup(client)


def check_launch() -> None:
    rejected({"CWE_MCP_BEARER_TOKEN": TOKEN}, "OPENAI_API_KEY")
    rejected({"OPENAI_API_KEY": KEY}, "CWE_MCP_BEARER_TOKEN")
    rejected(SECRETS | {"CWE_MCP_BEARER_TOKEN": KEY}, "CWE_MCP_BEARER_TOKEN")
    rejected(SECRETS | MODEL, "configuration_error")
    rejected(SECRETS | MODEL | RATES, "configuration_error")
    rejected(SECRETS | {"CWE_MCP_REASONING_MAX_USD": "0.001"}, "limit_reached")
    with running(SECRETS) as container:
        assert docker("exec", container, "id", "-u") != "0"
        docker(
            "exec",
            container,
            "sh",
            "-ec",
            "test -r LICENSE && test -r NOTICES.txt && test ! -w data/5.1/entries.jsonl",
        )
        asyncio.run(check_lookup())
    with running(
        SECRETS
        | PROXY
        | MODEL
        | RATES
        | {"CWE_MCP_REASONING_PRICING_DATE": "2026-12-26"}
    ):
        asyncio.run(check_http())


async def check_lookup() -> None:
    async with Client(URL + "/mcp", auth=BearerAuth(TOKEN)) as client:
        await lookup(client)


if __name__ == "__main__":
    assert docker("run", "--rm", "--network=none", IMAGE, "--version").startswith(
        "cwe-mcp "
    )
    rejected(
        SECRETS,
        "collection",
        "-v",
        "/dev/null:/opt/cwe-mcp/data/indexes/5.1/vectors.f32:ro",
    )
    with running(
        SECRETS | {"CWE_MCP_HTTP_ALLOWED_HOSTS": '["cwe.example.org"]'}, healthy=False
    ):
        pass
    asyncio.run(check_stdio())
    check_launch()
