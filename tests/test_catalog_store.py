import hashlib
import io
import json
from functools import partial
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import httpx
import pytest
from typer.testing import CliRunner

from cwe_mcp import catalog_store
from cwe_mcp.cli import app

XML = (Path(__file__).parent / "fixtures" / "catalog.xml").read_bytes()
BUILD = ["catalog", "build", "--version", "5.1"]
GET = ["catalog", "get"]
runner = CliRunner()


def archive(xml: bytes, name: str = "cwec_v5.1.xml") -> bytes:
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as output:
        output.writestr(name, xml)
    return buffer.getvalue()


def serve(monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://cwe.mitre.org/data/xml/cwec_v5.1.xml.zip"
        return httpx.Response(200, stream=httpx.ByteStream(data))

    transport = httpx.MockTransport(respond)
    monkeypatch.setattr(
        httpx, "AsyncClient", partial(httpx.AsyncClient, transport=transport)
    )
    source = catalog_store.RELEASE.model_copy(
        update={"sha256": hashlib.sha256(data).hexdigest()}
    )
    monkeypatch.setattr(catalog_store, "RELEASE", source)


@pytest.fixture
def installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(tmp_path))
    # The first entry sorts last. Its citation still uses the separate source ID 1.
    xml = XML.replace(b' ID="1"', b' ID="11"').replace(b'CWE_ID="1"', b'CWE_ID="11"')
    serve(monkeypatch, archive(xml.replace(b"Usable", b"Deprecated")))
    result = runner.invoke(app, BUILD)
    assert result.exit_code == 0, result.output
    directory = tmp_path / "5.1"
    assert result.stdout == (directory / "manifest.json").read_text()
    return directory


def test_build_is_reproducible_and_includes_notices(
    installed: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = json.loads((installed / "manifest.json").read_bytes())
    assert manifest["format_version"] == 1
    assert manifest["source"]["version"] == "5.1"
    assert manifest["counts"] == {
        "weaknesses": 3,
        "groupings": 1,
        "views": 2,
        "external_references": 1,
    }
    rows = (installed / "entries.jsonl").read_bytes().splitlines()
    assert [json.loads(line)["id"] for line in rows] == [2, 3, 4, 5, 6, 11]
    notice = (installed / "CWE-TERMS.txt").read_text()
    assert "Copyright ©" in notice and "royalty-free license" in notice
    assert set(manifest["checksums"]) == {
        "entries.jsonl",
        "references.jsonl",
        "CWE-TERMS.txt",
    }
    for name, digest in manifest["checksums"].items():
        assert hashlib.sha256((installed / name).read_bytes()).hexdigest() == digest

    assert runner.invoke(app, BUILD).exit_code == 0
    other = installed.parent / "second"
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(other))
    assert runner.invoke(app, BUILD).exit_code == 0
    for path in installed.iterdir():
        assert (other / "5.1" / path.name).read_bytes() == path.read_bytes()


def test_offline_lookup_and_unknown_id(
    installed: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(httpx, "AsyncClient")
    review = runner.invoke(app, [*GET, "CWE-11"])
    assert review.exit_code == 0, review.output
    assert runner.invoke(app, [*GET, "11", "--version", "5.1"]).stdout == review.stdout
    data = json.loads(review.stdout)
    assert data["version"] == "5.1"
    assert data["url"] == "https://cwe.mitre.org/data/definitions/11.html"
    assert data["eligibility"] == "review_required"
    assert data["record"]["mapping"]["usage"] == "Allowed-with-Review"
    assert data["record"]["mapping"]["reasons"] == ["Frequent Misuse", "CWE Overlap"]
    assert data["external_references"]["1"]["title"] == "First source"
    deprecated = json.loads(runner.invoke(app, [*GET, "2"]).stdout)
    assert deprecated["record"]["status"] == "Deprecated"
    assert deprecated["eligibility"] == "excluded"
    unknown = runner.invoke(app, [*GET, "9999"])
    assert unknown.exit_code != 0 and not unknown.stdout
    assert "Unknown CWE" in unknown.stderr


@pytest.mark.parametrize(
    ("payload", "error"),
    [
        (b"private-invalid-input", "ZIP archive"),
        (archive(XML, "../cwec_v5.1.xml"), "archive contents"),
        (archive(XML.replace(b'Version="5.1"', b'Version="5.0"')), "catalog XML"),
        (archive(XML.replace(b"2026-12-16", b"2026-12-15")), "release mismatch"),
    ],
    ids=["malformed", "wrong-member", "wrong-version", "wrong-date"],
)
def test_invalid_pinned_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: bytes, error: str
) -> None:
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(tmp_path))
    serve(monkeypatch, payload)
    result = runner.invoke(app, BUILD)
    assert result.exit_code != 0 and not result.stdout
    assert error in result.stderr and "private-invalid-input" not in result.stderr
    assert not list(tmp_path.iterdir())


def test_invalid_requests_fail_before_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(httpx, "AsyncClient")
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(tmp_path))
    for args in (
        BUILD[:-2],
        [*BUILD[:-1], "latest"],
        [*GET, "1", "--version", "../5.1"],
        [*GET, "CWE-1.0"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 2 and result.stderr and not result.stdout
    assert "missing" in runner.invoke(app, [*GET, "1"]).stderr
    assert not list(tmp_path.iterdir())


def test_settings_are_environment_only_and_lazy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("CWE_MCP_CATALOG_DIR", raising=False)
    (tmp_path / ".env").write_text("CWE_MCP_CATALOG_DIR=private-path")
    serve(monkeypatch, archive(XML))
    assert runner.invoke(app, BUILD).exit_code == 0
    assert (tmp_path / ".local/share/cwe-mcp/catalog/5.1/manifest.json").exists()
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", "private-path")
    result = runner.invoke(app, [*GET, "2"])
    assert result.exit_code != 0 and not result.stdout
    assert (
        "CWE_MCP_CATALOG_DIR" in result.stderr and "private-path" not in result.stderr
    )
    for flag in ("--help", "--version"):
        assert runner.invoke(app, [flag]).exit_code == 0


def test_download_error_does_not_leak_private_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("private-details", request=request)

    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(tmp_path))
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        partial(httpx.AsyncClient, transport=httpx.MockTransport(timeout)),
    )
    result = runner.invoke(app, BUILD)
    assert result.exit_code != 0 and not result.stdout
    assert "download" in result.stderr and "private-details" not in result.stderr
    assert not list(tmp_path.iterdir())


def test_download_and_decompression_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(tmp_path))
    payload = archive(XML)
    serve(monkeypatch, payload)
    monkeypatch.setattr(catalog_store, "_MAX_ZIP_BYTES", len(payload) - 1)
    assert "download limit" in runner.invoke(app, BUILD).stderr
    monkeypatch.setattr(catalog_store, "_MAX_ZIP_BYTES", len(payload))
    monkeypatch.setattr(catalog_store, "MAX_XML_BYTES", len(XML) - 1)
    assert "decompressed size limit" in runner.invoke(app, BUILD).stderr
    assert not list(tmp_path.iterdir())


def test_failed_rebuild_preserves_lookup(
    installed: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = runner.invoke(app, [*GET, "11"])
    assert before.exit_code == 0
    with monkeypatch.context() as patch:
        transport = httpx.MockTransport(
            lambda _: httpx.Response(200, stream=httpx.ByteStream(b"wrong"))
        )
        patch.setattr(
            httpx, "AsyncClient", partial(httpx.AsyncClient, transport=transport)
        )
        result = runner.invoke(app, BUILD)
        assert result.exit_code != 0 and "SHA-256 mismatch" in result.stderr
    # A different, validly pinned build also must not overwrite the release.
    with monkeypatch.context() as patch:
        serve(patch, archive(XML))
        assert runner.invoke(app, BUILD).exit_code != 0
    assert list(installed.parent.iterdir()) == [installed]
    assert runner.invoke(app, [*GET, "11"]).stdout == before.stdout


@pytest.mark.parametrize(
    "failure", ["format", "source", "counts", "checksum", "link", "missing"]
)
def test_rejects_corrupt_catalog_offline(
    installed: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    monkeypatch.delattr(httpx, "AsyncClient")
    path = installed / "manifest.json"
    manifest = json.loads(path.read_bytes())
    entries = installed / "entries.jsonl"
    match failure:
        case "format":
            manifest["format_version"] = 2
        case "source":
            manifest["source"]["sha256"] = "0" * 64
        case "counts":
            manifest["counts"]["views"] += 1
        case "checksum":
            entries.write_bytes(
                entries.read_bytes().replace(b"Minimal", b"private-data")
            )
        case "link":
            entries.write_bytes(
                entries.read_bytes().replace(b'"target_id":2', b'"target_id":99')
            )
            manifest["checksums"][entries.name] = hashlib.sha256(
                entries.read_bytes()
            ).hexdigest()
        case "missing":
            (installed / "CWE-TERMS.txt").unlink()
    path.write_text(json.dumps(manifest))
    result = runner.invoke(app, [*GET, "11"])
    assert result.exit_code != 0 and not result.stdout
    assert "catalog" in result.stderr.lower()
    assert "private-data" not in result.stderr and str(installed) not in result.stderr
