import asyncio
import hashlib
import json
from pathlib import Path

import httpx2
import numpy as np
import pytest
from typer.testing import CliRunner

from cwe_mcp.catalog_store import _publish
from cwe_mcp.catalog_xml import parse_catalog
from cwe_mcp.cli import app

runner = CliRunner()
BUILD = ["index", "build", "--version", "5.1"]
SEARCH = ["catalog", "search"]


@pytest.fixture
def release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(tmp_path))
    monkeypatch.delenv("CWE_MCP_INDEX_DIR", raising=False)
    xml = (Path(__file__).parent / "fixtures/catalog.xml").read_bytes()
    catalog = parse_catalog(
        xml.replace(b"Usable", b"Deprecated").replace(
            b"<Description>Minimal.</Description>",
            b"<Description>Minimal.</Description><Alternate_Terms><Alternate_Term><Term>XYZ</Term></Alternate_Term></Alternate_Terms>",
        )
    )
    _publish(tmp_path, catalog)
    return tmp_path / "5.1"


@pytest.fixture
def keyword(release: Path) -> Path:
    result = runner.invoke(app, [*BUILD, "--mode", "keyword"])
    assert result.exit_code == 0, result.output
    return release.parent / "indexes/5.1"


def test_offline_search(keyword: Path) -> None:
    result = runner.invoke(app, SEARCH, input="  xYz\n")
    assert result.exit_code == 0, result.exception
    report = json.loads(result.stdout)
    assert report["version"] == "5.1" and not report["truncated"]
    first, second = report["hits"]
    assert first["id"] == 1 and first["sources"] == ["alias", "keyword"]
    assert second["id"] == 2 and second["rank"] == 2
    assert second["status"] == "Deprecated" and second["eligibility"] == "excluded"
    assert second["url"] == "https://cwe.mitre.org/data/definitions/2.html"
    for query, expected in [
        ("cwe-4", 4),
        ("specific-context", 1),
        ("SECOND", 2),
        ("another", 6),
    ]:
        hits = json.loads(runner.invoke(app, SEARCH, input=query).stdout)["hits"]
        assert hits[0]["id"] == expected
    limited = runner.invoke(app, [*SEARCH, "--limit", "1"], input="graph")
    assert json.loads(limited.stdout)["truncated"]
    assert [h["id"] for h in json.loads(limited.stdout)["hits"]] == [5]
    for query in ("unknownword", "CWE-999", "...", "é" * 2048):
        assert json.loads(runner.invoke(app, SEARCH, input=query).stdout)["hits"] == []
    for invalid in (b"", b"  ", b"private\xff", b"private\0", b"a" * 4097):
        error = runner.invoke(app, SEARCH, input=invalid)
        assert (
            error.exit_code == 1 and not error.stdout and "private" not in error.stderr
        )


@pytest.mark.parametrize("change", ["rows", "preparation", "offsets", "missing"])
def test_rejects_corrupt_index_without_rebuilding(keyword: Path, change: str) -> None:
    path = keyword / "manifest.json"
    manifest = json.loads(path.read_bytes())
    if change == "rows":
        manifest["rows"].reverse()
    elif change == "preparation":
        del manifest["preparation"]
    elif change == "offsets":
        (keyword / "bm25.json").write_text("{}")
    else:
        (keyword / "bm25.json").unlink()
    path.write_text(json.dumps(manifest))
    before = {p.name: p.read_bytes() for p in keyword.iterdir()}
    assert runner.invoke(app, SEARCH, input="private").exit_code == 1
    assert runner.invoke(app, BUILD).exit_code == 1
    assert before == {p.name: p.read_bytes() for p in keyword.iterdir()}
    assert runner.invoke(app, ["catalog", "get", "1"]).exit_code == 0


HYBRID = [*BUILD, "--mode", "hybrid"]


@pytest.fixture
def embeddings(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    monkeypatch.setenv("OPENAI_API_KEY", "private-key")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid")
    monkeypatch.setenv("CWE_MCP_EMBEDDING_PRICING_DATE", "2026-12-26")
    monkeypatch.setenv("CWE_MCP_EMBEDDING_USD_PER_MILLION", "1")
    monkeypatch.setenv("CWE_MCP_EMBEDDING_MAX_USD", "0.02")
    calls: list[list[str]] = []

    async def respond(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        assert str(request.url) == "https://api.openai.com/v1/embeddings"
        inputs = json.loads(request.content)["input"]
        calls.append(inputs)
        rows = [
            {
                "object": "embedding",
                "index": i,
                "embedding": [0.0] * i + [2.0] + [0.0] * (1535 - i),
            }
            for i in reversed(range(len(inputs)))
        ]
        return httpx2.Response(
            200,
            json={
                "object": "list",
                "model": "text-embedding-3-small",
                "data": rows,
                "usage": {"prompt_tokens": 1, "total_tokens": 1},
            },
        )

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    return calls


def test_hybrid_preview_build_reuse(
    release: Path, embeddings: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = release.parent / "indexes/5.1"
    preview = json.loads(runner.invoke(app, HYBRID).stdout)
    assert preview["rows"] == 6 and preview["batches"] == 1 and preview["preview"]
    assert not embeddings and not directory.exists()
    result = runner.invoke(app, [*HYBRID, "--live"])
    assert result.exit_code == 0, (result.output, result.exception)
    assert json.loads(result.stdout)["estimated_usd"] == "0.000001"
    assert embeddings[0][0].startswith("First\nXYZ\nA specific")
    assert (
        "Test report" not in embeddings[0][0]
        and "private-key" not in result.output
        and "specific" not in result.output
    )
    vectors = np.fromfile(directory / "vectors.f32", dtype="<f4").reshape(6, 1536)
    assert np.array_equal(vectors, np.eye(6, 1536))
    monkeypatch.delenv("OPENAI_API_KEY")
    assert json.loads(runner.invoke(app, [*HYBRID, "--live"]).stdout)["reused"]
    assert len(embeddings) == 1


@pytest.mark.parametrize("change", ["swap", "short", "model", "nan"])
def test_matrix_verification(
    release: Path, embeddings: list[list[str]], change: str
) -> None:
    assert runner.invoke(app, [*HYBRID, "--live"]).exit_code == 0
    directory = release.parent / "indexes/5.1"
    path = directory / "manifest.json"
    manifest = json.loads(path.read_bytes())
    matrix = directory / "vectors.f32"
    data = matrix.read_bytes()
    if change == "model":
        manifest["embedding"]["model"] = "other-1536"
    elif change == "swap":
        data = data[6144:12288] + data[:6144] + data[12288:]
    elif change == "nan":
        data = np.float32(np.nan).tobytes() + data[4:]
    else:
        data = data[:-4]
    matrix.write_bytes(data)
    manifest["checksums"][matrix.name] = hashlib.sha256(data).hexdigest()
    path.write_text(json.dumps(manifest))
    assert runner.invoke(app, [*HYBRID, "--live"]).exit_code == 1
    assert len(embeddings) == 1


@pytest.mark.parametrize(
    "failure",
    [
        "missing",
        "duplicate",
        "dimensions",
        "zero",
        "model",
        "budget",
        "timeout",
        "retry",
    ],
)
def test_failed_build(
    keyword: Path,
    embeddings: list[list[str]],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    new = keyword.parent / "new"
    monkeypatch.setenv("CWE_MCP_INDEX_DIR", str(new))
    if failure == "budget":
        monkeypatch.setenv("CWE_MCP_EMBEDDING_MAX_USD", "0.000001")
    if failure == "retry":
        monkeypatch.setenv("CWE_MCP_EMBEDDING_MAX_REQUESTS", "1")
        monkeypatch.setenv("CWE_MCP_EMBEDDING_RETRIES", "1")
    if failure == "timeout":
        monkeypatch.setenv("CWE_MCP_EMBEDDING_TIMEOUT_SECONDS", "1")

    async def bad(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        embeddings.append(json.loads(request.content)["input"])
        if failure == "timeout":
            await asyncio.sleep(5)
        if failure == "retry":
            return httpx2.Response(503, text="private response")
        rows = [
            {
                "object": "embedding",
                "index": 0 if failure == "duplicate" else i,
                "embedding": [0 if failure == "zero" else 1]
                * (1 if failure == "dimensions" else 1536),
            }
            for i in range(5 if failure == "missing" else 6)
        ]
        return httpx2.Response(
            200,
            json={
                "model": "private response"
                if failure == "model"
                else "text-embedding-3-small",
                "data": rows,
                "object": "list",
                "usage": {"prompt_tokens": 1, "total_tokens": 1},
            },
        )

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", bad)
    result = runner.invoke(app, [*HYBRID, "--live"])
    assert (
        result.exit_code == 1 and not result.stdout and "private" not in result.stderr
    )
    assert not new.exists() and len(embeddings) == (0 if failure == "budget" else 1)
    monkeypatch.delenv("CWE_MCP_INDEX_DIR")
    assert runner.invoke(app, SEARCH, input="XYZ").exit_code == 0
