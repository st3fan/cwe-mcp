import hashlib
import io
import os
import tarfile
from pathlib import Path

import numpy as np
import pytest
from bundle import install, pack

from cwe_mcp.catalog_store import _publish
from cwe_mcp.catalog_xml import parse_catalog
from cwe_mcp.index import Collection, Corpus, SearchError, publish


@pytest.fixture
def data(tmp_path: Path) -> bytes:
    xml = Path(__file__).parents[1] / "tests/fixtures/catalog.xml"
    _publish(tmp_path, parse_catalog(xml.read_bytes()))
    corpus = Corpus.read(tmp_path / "5.1")
    publish(corpus, tmp_path / "hybrid", np.eye(6, 1536, dtype=np.float32))
    return pack(tmp_path / "5.1", tmp_path / "hybrid")


def test_reproducible_bundle_and_installation(tmp_path: Path, data: bytes) -> None:
    root = tmp_path / "installed"
    install(data, hashlib.sha256(data).hexdigest(), root)
    catalog, index = root / "5.1", root / "indexes/5.1"
    collection = Collection.read(Corpus.read(catalog), index, require_vectors=True)
    assert collection.manifest.documents == 6
    assert {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} == {
        "5.1/CWE-TERMS.txt",
        "5.1/entries.jsonl",
        "5.1/manifest.json",
        "5.1/references.jsonl",
        "indexes/5.1/bm25.json",
        "indexes/5.1/manifest.json",
        "indexes/5.1/vectors.f32",
    }
    os.utime(index / "vectors.f32", (100, 100))
    (catalog / "unrelated").write_text("private")
    assert pack(catalog, index) == data
    with pytest.raises(ValueError):
        install(data, hashlib.sha256(data).hexdigest(), root)
    assert (catalog / "unrelated").read_text() == "private"


def test_rejects_bad_pin_and_mixed_collection(tmp_path: Path, data: bytes) -> None:
    root = tmp_path / "installed"
    with pytest.raises(ValueError, match="SHA-256"):
        install(data, "0" * 64, root)
    mixed = data.replace(b'"fields-v1"', b'"fields-v2"')
    with pytest.raises(SearchError):
        install(mixed, hashlib.sha256(mixed).hexdigest(), root)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        offset = archive.getmember("indexes/5.1/vectors.f32").offset_data
    damaged = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1 :]
    with pytest.raises(SearchError):
        install(damaged, hashlib.sha256(damaged).hexdigest(), root)
    assert not root.exists()


@pytest.mark.parametrize("change", ["path", "link", "extra", "missing", "duplicate"])
def test_rejects_unexpected_members(tmp_path: Path, data: bytes, change: str) -> None:
    output = io.BytesIO()
    with (
        tarfile.open(fileobj=io.BytesIO(data)) as source,
        tarfile.open(fileobj=output, mode="w") as target,
    ):
        for entry in source:
            stream = source.extractfile(entry)
            if entry.name == "5.1/entries.jsonl":
                if change == "path":
                    entry.name = "../escape"
                if change == "link":
                    entry.type, entry.linkname, entry.size = (
                        tarfile.SYMTYPE,
                        "../escape",
                        0,
                    )
                if change == "missing":
                    continue
                if change == "duplicate":
                    target.addfile(entry, source.extractfile(entry))
            target.addfile(entry, stream)
        if change == "extra":
            target.addfile(tarfile.TarInfo("extra"))
    bad = output.getvalue()
    with pytest.raises(ValueError):
        install(bad, hashlib.sha256(bad).hexdigest(), tmp_path / "installed")
    assert not (tmp_path / "installed").exists()
    assert not (tmp_path / "escape").exists()
