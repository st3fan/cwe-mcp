import json
from pathlib import Path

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
