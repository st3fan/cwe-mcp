"""Offline assembly and installation of the data shipped in the Linux image."""

import argparse
import hashlib
import io
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from cwe_mcp.catalog_store import RELEASE, CatalogError
from cwe_mcp.index import Collection, Corpus, SearchError

CATALOG = Path(RELEASE.version)
INDEX = Path("indexes") / RELEASE.version
FILES = (
    CATALOG / "CWE-TERMS.txt",
    CATALOG / "entries.jsonl",
    CATALOG / "manifest.json",
    CATALOG / "references.jsonl",
    INDEX / "bm25.json",
    INDEX / "manifest.json",
    INDEX / "vectors.f32",
)
MAX_BYTES = 32 * 1024 * 1024


def pack(catalog: Path, index: Path) -> bytes:
    Collection.read(Corpus.read(catalog), index, require_vectors=True)
    buffer = io.BytesIO()
    # Store plain USTAR so neither local metadata nor compressor versions affect the pin.
    with tarfile.open(
        fileobj=buffer, mode="w:", format=tarfile.USTAR_FORMAT
    ) as archive:
        for path in FILES:
            source = (catalog if path.parent == CATALOG else index) / path.name
            if source.is_symlink() or not source.is_file():
                raise ValueError("Expected a regular data file")
            info = tarfile.TarInfo(path.as_posix())
            info.mode = 0o444
            info.size = source.stat().st_size
            if buffer.tell() + info.size > MAX_BYTES:
                raise ValueError("Data bundle exceeds size limit")
            with source.open("rb") as stream:
                archive.addfile(info, stream)
    data = buffer.getvalue()
    with TemporaryDirectory() as tmp:
        install(data, hashlib.sha256(data).hexdigest(), Path(tmp) / "check")
    return data


def install(data: bytes, expected: str, destination: Path) -> None:
    if len(data) > MAX_BYTES or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Data bundle size or SHA-256 mismatch")
    if destination.exists():
        raise ValueError("Choose a new data directory")
    with TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp)
        (stage / CATALOG).mkdir()
        (stage / INDEX).mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            # Only write to known paths. Never apply archive ownership or follow links.
            for path in FILES:
                item = archive.next()
                if (
                    item is None
                    or item.name != path.as_posix()
                    or item.type != tarfile.REGTYPE
                    or item.sparse is not None
                    or not 0 < item.size <= MAX_BYTES
                ):
                    raise ValueError("Invalid data bundle member")
                stream = archive.extractfile(item)
                assert stream is not None
                with stream:
                    (stage / path).write_bytes(stream.read())
                (stage / path).chmod(0o444)
            if archive.next() is not None:
                raise ValueError("Unexpected data bundle member")
        Collection.read(
            Corpus.read(stage / CATALOG), stage / INDEX, require_vectors=True
        )
        for directory in (stage / CATALOG, stage / INDEX, stage / INDEX.parent, stage):
            directory.chmod(0o755)
        stage.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("pack")
    create.add_argument("catalog", type=Path)
    create.add_argument("index", type=Path)
    create.add_argument("archive", type=Path)
    unpack = commands.add_parser("install")
    unpack.add_argument("archive", type=Path)
    unpack.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "pack":
            payload = pack(args.catalog, args.index)
            with args.archive.open("xb") as output:
                output.write(payload)
            print(hashlib.sha256(payload).hexdigest())
        else:
            pin = Path(__file__).with_name("bundle.sha256").read_text().strip()
            with args.archive.open("rb") as source:
                install(source.read(MAX_BYTES + 1), pin, args.destination)
    except (CatalogError, SearchError, ValueError, OSError, tarfile.TarError) as exc:
        parser.exit(1, f"Cannot {args.command} data bundle: {exc}\n")
