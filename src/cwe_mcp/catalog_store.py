"""Build and verify immutable, versioned CWE catalog directories."""

import asyncio
import hashlib
import io
import zlib
from collections import Counter
from datetime import date
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal
from zipfile import BadZipFile, ZipFile

import httpx
from pydantic import BaseModel, ConfigDict, TypeAdapter

from .catalog import Catalog, CatalogEntry, ExternalReference
from .catalog_xml import MAX_XML_BYTES, parse_catalog


class CatalogError(Exception):
    """A catalog failure safe to report without source data or local paths."""


class Release(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal["5.1"]
    release_date: date
    url: str
    sha256: str


RELEASE = Release(
    version="5.1",
    release_date=date(2026, 12, 16),
    url="https://cwe.mitre.org/data/xml/cwec_v5.1.xml.zip",
    sha256="e04ddb2205652ad60d85116333e20b88f136229b9207b34b6b43dcff15257a56",
)
_MAX_ZIP_BYTES = 8 * 1024 * 1024
_ENTRY = TypeAdapter(CatalogEntry)
_NOTICE = "CWE-TERMS.txt"


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    format_version: int
    source: Release
    counts: dict[str, int]
    checksums: dict[str, str]


class ReferenceRow(BaseModel):
    reference_id: str
    reference: ExternalReference


def _counts(catalog: Catalog) -> dict[str, int]:
    kinds = Counter(entry.kind for entry in catalog.entries.values())
    return {
        "weaknesses": kinds["weakness"],
        "groupings": kinds["grouping"],
        "views": kinds["view"],
        "external_references": len(catalog.external_references),
    }


def _checksums(payloads: dict[str, bytes]) -> dict[str, str]:
    return {name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()}


def _read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise CatalogError("Catalog file exceeds the size limit.")
    return data


def load_catalog(directory: Path) -> Catalog:
    """Verify a local release without trusting file names from its manifest."""
    try:
        manifest = Manifest.model_validate_json(
            _read(directory / "manifest.json", 65536)
        )
        if manifest.format_version != 1 or manifest.source != RELEASE:
            raise CatalogError("Unsupported catalog format or source release.")
        payloads = {
            "entries.jsonl": _read(directory / "entries.jsonl", 32 * 1024 * 1024),
            "references.jsonl": _read(directory / "references.jsonl", 8 * 1024 * 1024),
            _NOTICE: _read(directory / _NOTICE, 65536),
        }
        if manifest.checksums != _checksums(payloads):
            raise CatalogError("Catalog checksum mismatch.")
        if payloads[_NOTICE] != files("cwe_mcp").joinpath(_NOTICE).read_bytes():
            raise CatalogError("Invalid MITRE license notice.")

        entries: dict[int, CatalogEntry] = {}
        for line in payloads["entries.jsonl"].splitlines():
            entry = _ENTRY.validate_json(line, strict=True)
            if entries and entry.id <= next(reversed(entries)):
                raise CatalogError("Duplicate or unordered catalog entry.")
            entries[entry.id] = entry
        references: dict[str, ExternalReference] = {}
        for line in payloads["references.jsonl"].splitlines():
            row = ReferenceRow.model_validate_json(line, strict=True)
            if references and row.reference_id <= next(reversed(references)):
                raise CatalogError("Duplicate or unordered external reference.")
            references[row.reference_id] = row.reference
        catalog = Catalog(
            version=manifest.source.version,
            release_date=manifest.source.release_date,
            entries=entries,
            external_references=references,
        )
        if manifest.counts != _counts(catalog):
            raise CatalogError("Catalog record counts do not match the manifest.")
        return catalog
    except FileNotFoundError as exc:
        raise CatalogError("Local catalog is missing or incomplete.") from exc
    except OSError as exc:
        raise CatalogError("Cannot read the local catalog.") from exc
    except ValueError as exc:
        raise CatalogError("Invalid catalog manifest, records or references.") from exc


def _publish(root: Path, catalog: Catalog) -> Manifest:
    payloads = {
        "entries.jsonl": b"".join(
            _ENTRY.dump_json(entry) + b"\n"
            for _, entry in sorted(catalog.entries.items())
        ),
        "references.jsonl": b"".join(
            ReferenceRow(reference_id=key, reference=ref).model_dump_json().encode()
            + b"\n"
            for key, ref in sorted(catalog.external_references.items())
        ),
        _NOTICE: files("cwe_mcp").joinpath(_NOTICE).read_bytes(),
    }
    manifest = Manifest(
        format_version=1,
        source=RELEASE,
        counts=_counts(catalog),
        checksums=_checksums(payloads),
    )
    payloads["manifest.json"] = manifest.model_dump_json(indent=2).encode() + b"\n"
    root.mkdir(parents=True, exist_ok=True)
    destination = root / catalog.version
    with TemporaryDirectory(dir=root) as temporary:
        stage = Path(temporary)
        for name, data in payloads.items():
            (stage / name).write_bytes(data)
        if load_catalog(stage) != catalog:
            raise CatalogError("Staged catalog does not match the source.")
        # Reuse only an exact copy of the verified build. Never displace a live release.
        if destination.exists():
            if any(
                _read(destination / name, len(data)) != data
                for name, data in payloads.items()
            ):
                raise CatalogError(
                    "Existing catalog differs. Choose a new catalog directory."
                )
        else:
            stage.rename(destination)
    return manifest


async def build_catalog(root: Path) -> Manifest:
    """Download only the reviewed MITRE archive, then verify before opening it."""
    data = bytearray()
    try:
        async with (
            asyncio.timeout(60),
            httpx.AsyncClient() as client,
            client.stream(
                "GET",
                RELEASE.url,
                headers={"Accept-Encoding": "identity"},
                timeout=15,
                follow_redirects=False,
            ) as response,
        ):
            response.raise_for_status()
            async for chunk in response.aiter_raw():
                if len(data) + len(chunk) > _MAX_ZIP_BYTES:
                    raise CatalogError("MITRE archive exceeds the download limit.")
                data.extend(chunk)
    except (OSError, ValueError, httpx.HTTPError, httpx.InvalidURL) as exc:
        raise CatalogError("Could not download the CWE archive from MITRE.") from exc
    if hashlib.sha256(data).hexdigest() != RELEASE.sha256:
        raise CatalogError("MITRE archive SHA-256 mismatch. Check the release pin.")

    member = f"cwec_v{RELEASE.version}.xml"
    try:
        with ZipFile(io.BytesIO(data)) as archive:
            if archive.namelist() != [member]:
                raise CatalogError("Unexpected MITRE archive contents.")
            info = archive.getinfo(member)
            if info.file_size > MAX_XML_BYTES:
                raise CatalogError("MITRE XML exceeds the decompressed size limit.")
            with archive.open(info) as stream:
                xml = stream.read(MAX_XML_BYTES + 1)
    except (BadZipFile, EOFError, RuntimeError, OSError, ValueError, zlib.error) as exc:
        raise CatalogError("Invalid MITRE ZIP archive.") from exc
    try:
        catalog = parse_catalog(xml)
    except ValueError as exc:
        raise CatalogError("Invalid or unsupported MITRE catalog XML.") from exc
    if (catalog.version, catalog.release_date) != (
        RELEASE.version,
        RELEASE.release_date,
    ):
        raise CatalogError("MITRE catalog release mismatch.")
    try:
        return _publish(root, catalog)
    except OSError as exc:
        raise CatalogError(
            "Cannot publish the local catalog. Check CWE_MCP_CATALOG_DIR."
        ) from exc
