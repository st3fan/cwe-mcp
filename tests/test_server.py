import asyncio
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from cwe_mcp.catalog_store import _publish
from cwe_mcp.catalog_xml import parse_catalog

CLI = str(Path(sys.executable).with_name("cwe-mcp"))
CATALOG = parse_catalog((Path(__file__).parent / "fixtures/catalog.xml").read_bytes())


@pytest.fixture
def environment(tmp_path: Path) -> dict[str, str]:
    _publish(tmp_path, CATALOG)
    return {"CWE_MCP_CATALOG_DIR": str(tmp_path)}


async def check_lookup(client: Client) -> None:
    tools = (await client.list_tools()).tools
    assert [tool.name for tool in tools] == ["get_cwe"]
    assert tools[0].input_schema["required"] == ["identifier"]
    assert tools[0].output_schema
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


def test_stdio(
    tmp_path: Path, environment: dict[str, str], capfd: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").write_text("FASTMCP_LOG_LEVEL=invalid\n")

    async def exercise() -> None:
        params = StdioServerParameters(
            command=CLI, args=["serve"], env=environment, cwd=tmp_path
        )
        async with Client(params, read_timeout_seconds=15) as client:
            await check_lookup(client)

    asyncio.run(exercise())
    assert "private-text" not in capfd.readouterr().err


def test_stdio_rejects_oversize_and_corruption(
    tmp_path: Path, environment: dict[str, str]
) -> None:
    for error in ("message size", "catalog"):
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
