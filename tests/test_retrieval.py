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
from cwe_mcp.embeddings import build
from cwe_mcp.index import Collection, Corpus, SearchError, publish
from cwe_mcp.search import Query, Traversal, rank, search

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


@pytest.mark.parametrize(
    "change", ["rows", "preparation", "offsets", "remapped", "missing"]
)
def test_rejects_corrupt_index_without_rebuilding(keyword: Path, change: str) -> None:
    path = keyword / "manifest.json"
    manifest = json.loads(path.read_bytes())
    if change == "rows":
        manifest["rows"].reverse()
    elif change == "preparation":
        del manifest["preparation"]
    elif change == "offsets":
        (keyword / "bm25.json").write_text("{}")
    elif change == "remapped":
        postings = keyword / "bm25.json"
        data = json.loads(postings.read_bytes())
        offset = data["offsets"][data["vocabulary"].index("specific")]
        data["indices"][offset] = 1  # Only the first document contains this word.
        postings.write_text(json.dumps(data))
        manifest["checksums"][postings.name] = hashlib.sha256(
            postings.read_bytes()
        ).hexdigest()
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
    assert "Embedding batch 1/1 completed" in result.stderr
    assert result.stderr.index("verification") < result.stderr.index("publication")
    assert "Index build completed" in result.stderr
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


def test_concurrent_startup_and_interrupted_build(
    release: Path, embeddings: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    template = Corpus.read(release).catalog
    entries = {
        i: template.entries[1].model_copy(update={"id": i}) for i in range(1, 34)
    }
    corpus = Corpus(
        template.model_copy(update={"entries": entries}),
        "test",
        dict.fromkeys(entries, "private text"),
    )
    target = release.parent / "cache" / "index"
    started = asyncio.Event()
    respond = httpx2.AsyncHTTPTransport.handle_async_request

    async def pause(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        response = await respond(transport, request)
        if len(embeddings) == 2:
            started.set()
            await asyncio.Event().wait()
        return response

    async def exercise() -> None:
        with monkeypatch.context() as patch:
            patch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", pause)
            first = asyncio.create_task(build(corpus, target, live=True, startup=True))
            await asyncio.wait_for(started.wait(), timeout=5)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
        assert not target.exists()
        with pytest.raises(SearchError, match="embedding batch 2/2") as interrupted:
            await build(corpus, target, live=True, startup=True)
        assert "docker compose run --rm cwe-mcp index build" in str(interrupted.value)
        marker = target.parent / ".index.lock"
        assert b"private" not in marker.read_bytes()
        for data, expected in [
            (b"pending\n", "no progress or failure details"),
            (b"pending\nHTTP 503", "Previous index build failed: HTTP 503"),
            (b"pending\nHTTP 404\nprivate", "invalid"),
        ]:
            marker.write_bytes(data)
            with pytest.raises(SearchError, match=expected) as blocked:
                await build(corpus, target, live=True, startup=True)
            assert "private" not in str(blocked.value) and "404" not in str(
                blocked.value
            )
        assert len(embeddings) == 2
        owner, waiter = await asyncio.gather(
            build(corpus, target, live=True),
            build(corpus, target, live=True, startup=True),
        )
        assert owner["requests"] == 2 and waiter["reused"] and waiter["batches"] == 0
        assert len(embeddings) == 4
        Collection.read(corpus, target, require_vectors=True)

    asyncio.run(exercise())


def test_no_spend_on_bad_destination_or_build_budget(
    release: Path, embeddings: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = release.parent / "cache"
    monkeypatch.setenv("CWE_MCP_INDEX_CACHE_DIR", str(parent))
    parent.touch()
    result = runner.invoke(app, [*HYBRID, "--live"])
    assert result.exit_code == 1 and "writable cache" in result.stderr
    parent.unlink()
    monkeypatch.setenv("CWE_MCP_BUILD_MAX_USD", "0.000001")
    result = runner.invoke(app, [*HYBRID, "--live"])
    assert result.exit_code == 1 and "limits" in result.stderr
    assert not embeddings and not parent.exists()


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
        "string_index",
        "boolean_component",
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
        if failure == "string_index":
            rows[0]["index"] = "0"
        if failure == "boolean_component":
            rows[0]["embedding"] = [True] * 1536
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


def test_search_opt_in(
    release: Path, embeddings: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert runner.invoke(app, [*HYBRID, "--live"]).exit_code == 0
    embeddings.clear()
    semantic = [*SEARCH, "--mode", "semantic"]
    hybrid = [*SEARCH, "--mode", "hybrid"]
    assert (
        json.loads(runner.invoke(app, hybrid, input="CWE-2").stdout)["hits"][0]["id"]
        == 2
    )
    assert not json.loads(runner.invoke(app, semantic, input="...").stdout)["hits"]
    assert runner.invoke(app, hybrid, input="x" * 4097).exit_code == 1
    assert runner.invoke(app, SEARCH, input="private wording").exit_code == 0
    collection = Collection.read(Corpus.read(release), release.parent / "indexes/5.1")
    with pytest.raises(SearchError, match="mode"):
        asyncio.run(search(collection, "private wording", mode="offline"))  # type: ignore[arg-type]
    assert not embeddings
    result = runner.invoke(app, semantic, input=" private   wording ")
    assert "private" not in result.output
    assert json.loads(result.stdout)["hits"][0]["sources"] == ["semantic"]
    assert embeddings == [["private wording"]]
    assert (
        json.loads(runner.invoke(app, hybrid, input="Second").stdout)["hits"][0]["id"]
        == 2
    )
    hits = json.loads(runner.invoke(app, hybrid, input="XYZ").stdout)["hits"]
    assert [h["id"] for h in hits] == [1, 2]

    async def fail(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        return httpx2.Response(400, text="private error")

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", fail)
    failure = runner.invoke(app, hybrid, input="XYZ private")
    assert (
        failure.exit_code == 1
        and not failure.stdout
        and "private" not in failure.stderr
    )
    assert "provider" in failure.stderr


def test_equal_fusion_scores_at_cutoff(release: Path) -> None:
    template = Corpus.read(release).catalog
    entries = {
        i: template.entries[1].model_copy(update={"id": i}) for i in range(1, 40)
    }
    corpus = Corpus(
        template.model_copy(update={"entries": entries}),
        "test",
        dict.fromkeys(entries, "needle"),
    )
    # Keyword ranks follow ID. Swapping semantic ranks gives four equal
    # reciprocal sums of 5/198 at positions 18–21, as in the CWE 5.1 tie.
    vectors = np.zeros((39, 1536), dtype=np.float32)
    vectors[:, 0] = np.linspace(0.95, 0.45, 39)
    vectors[:, 1] = np.sqrt(1 - vectors[:, 0] ** 2)
    vectors[[5, 11, 27, 38]] = vectors[[38, 27, 11, 5]]
    directory = release.parent / "ties"
    publish(corpus, directory, vectors)
    vector = np.zeros(1536, dtype=np.float32)
    vector[0] = 1
    results = rank(
        Collection.read(corpus, directory),
        Query.parse("needle"),
        "hybrid",
        19,
        candidates=False,
        vector=vector,
    )
    assert [hit.id for hit in results.hits[-2:]] == [6, 12]


def test_channel_cutoffs_and_expansion(release: Path) -> None:
    template = Corpus.read(release).catalog
    edge = template.entries[1].relationships[0].model_copy(update={"view_id": 1000})
    entries = {}
    texts = {}
    vectors = np.zeros((150, 1536), dtype=np.float32)
    # 51 excluded hits precede both lists. 52–100 only match the word,
    # 101–149 only the vector. 150 ranks 50th in both eligible lists.
    for i in range(1, 151):
        record = template.entries[2 if i <= 51 else 1]
        entries[i] = record.model_copy(
            update={"id": i, "name": str(i), "relationships": (), "alternate_terms": ()}
        )
        texts[i] = "needle" if i <= 100 else "needle padding" if i == 150 else "other"
        cosine = 1.0 if i <= 51 else 0.1 if i <= 100 else 0.6 if i == 150 else 0.8
        vectors[i - 1, :2] = [cosine, np.sqrt(1 - cosine**2)]
    # Two excluded parents, a repeated edge, a cycle and unrelated links.
    entries[53].relationships = (edge, edge, edge.model_copy(update={"target_id": 3}))
    entries[2].relationships = (edge.model_copy(update={"target_id": 53}),)
    entries[52].relationships = (
        edge.model_copy(update={"view_id": 5}),
        edge.model_copy(update={"nature": "CanPrecede"}),
    )
    catalog = template.model_copy(update={"entries": entries})
    corpus = Corpus(catalog, "test", texts)
    directory = release.parent / "rank"
    publish(corpus, directory, vectors)
    collection = Collection.read(corpus, directory)
    query = Query.parse("needle")
    vector = vectors[0]
    assert rank(collection, query, "keyword", 1, candidates=True).hits[0].id == 52
    assert (
        rank(collection, query, "semantic", 1, candidates=True, vector=vector)
        .hits[0]
        .id
        == 101
    )
    hits = rank(collection, query, "hybrid", 3, candidates=True, vector=vector).hits
    assert [h.id for h in hits] == [150, 52, 101]
    assert hits[0].channel_ranks == {"keyword": 50, "semantic": 50}
    expanded = rank(
        collection, query, "expanded", 3, candidates=True, vector=vector
    ).hits
    # One hierarchy boost, regardless of path count: 1.25/62 > 2/110 > 1/61.
    assert [h.id for h in expanded] == [53, 150, 52]
    assert not expanded[2].traversal
    assert len(expanded[0].traversal) == 3
    assert set(expanded[0].traversal) == {
        Traversal(seed=2, direction="forward"),
        Traversal(seed=2, direction="reverse"),
        Traversal(seed=3, direction="reverse"),
    }
    assert not rank(
        collection, Query.parse("CWE-2"), "expanded", 5, candidates=True
    ).hits
    entries[52].name = "Needle"
    assert (
        rank(collection, query, "hybrid", 1, candidates=True, vector=vector).hits[0].id
        == 52
    )
    unrelated = np.zeros(1536, dtype=np.float32)
    unrelated[:3] = [0.2, 0.1, np.sqrt(0.95)]
    assert not rank(
        collection,
        Query.parse("orchid"),
        "hybrid",
        1,
        candidates=False,
        vector=unrelated,
    ).hits
