"""Immutable search artifacts bound to a verified local release."""

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

import bm25s  # type: ignore[import-untyped]
import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, NonNegativeInt

from .catalog import Catalog, CatalogEntry, Grouping, Weakness
from .catalog_store import load_catalog
from .provider import EmbeddingProfile

QUERY_PREFIX = "Instruct: Retrieve CWE entries that identify the root cause described in this software vulnerability report.\nQuery: "


class SearchError(Exception):
    """A query or collection error safe for callers to display."""


def normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFC", text).split())


def fields(entry: CatalogEntry) -> list[str]:
    parts = [entry.name]
    if isinstance(entry, Weakness):
        parts.extend(term.term for term in entry.alternate_terms)
        parts.extend((entry.description, entry.extended_description or ""))
    else:
        parts.append(entry.summary if isinstance(entry, Grouping) else entry.objective)
    return [normalize(part) for part in parts if part.strip()]


def tokens(text: str) -> list[str]:
    return re.findall(r"[^\W_]+", text.casefold())


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError as exc:
        raise SearchError("Search collection is missing or unreadable.") from exc
    if len(data) > limit:
        raise SearchError("Search artifact exceeds the size limit.")
    return data


@dataclass(frozen=True)
class Corpus:
    catalog: Catalog
    catalog_digest: str
    texts: dict[int, str]

    @classmethod
    def read(cls, directory: Path) -> Corpus:
        catalog = load_catalog(directory)
        texts = {}
        for number, entry in sorted(catalog.entries.items()):
            text = "\n".join(fields(entry))
            if len(text.encode()) > 4096:
                raise SearchError(f"CWE-{number} exceeds the index input limit.")
            texts[number] = text
        return cls(catalog, digest(_read(directory / "manifest.json", 65536)), texts)


class EmbeddingSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    model: str
    dimensions: int = Field(ge=1, le=4096)
    provider: Literal["omlx"] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    revision: str | None = Field(default=None, exclude_if=lambda v: v is None)
    query_prefix: str | None = Field(default=None, exclude_if=lambda v: v is None)
    format: Literal["unit-f32le-v1"]
    row_hashes: tuple[str, ...]

    @classmethod
    def create(
        cls, profile: EmbeddingProfile | None, hashes: tuple[str, ...]
    ) -> EmbeddingSpec:
        local = profile is not None and profile.provider == "omlx"
        return cls(
            model=profile.model if profile else "text-embedding-3-small",
            dimensions=profile.dimensions if profile else 1536,
            provider="omlx" if local else None,
            revision=profile.revision if profile else None,
            query_prefix=QUERY_PREFIX if local else None,
            format="unit-f32le-v1",
            row_hashes=hashes,
        )


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    format_version: Literal[1] = 1
    catalog_version: str
    catalog_sha256: str
    preparation: Literal["fields-v1"] = "fields-v1"
    tokenizer: Literal["unicode-words-v1"] = "unicode-words-v1"
    bm25s_version: str
    numpy_version: str
    method: Literal["lucene"] = "lucene"
    k1: float = 1.5
    b: float = 0.75
    rows: tuple[tuple[int, str], ...]
    documents: int
    checksums: dict[str, str]
    embedding: EmbeddingSpec | None = None

    @classmethod
    def cache_key(cls, corpus: Corpus, profile: EmbeddingProfile) -> str:
        # Everything verified on read except the outputs of the build itself.
        identity = cls.create(corpus, {}, None, profile)
        identity.embedding = EmbeddingSpec.create(profile, ())
        return digest(identity.model_dump_json().encode())

    @classmethod
    def create(
        cls,
        corpus: Corpus,
        payloads: dict[str, bytes],
        vectors: NDArray[np.float32] | None,
        profile: EmbeddingProfile | None,
    ) -> Manifest:
        embedding = None
        if vectors is not None:
            embedding = EmbeddingSpec.create(
                profile, tuple(digest(row.tobytes()) for row in vectors)
            )
        return cls(
            embedding=embedding,
            catalog_version=corpus.catalog.version,
            catalog_sha256=corpus.catalog_digest,
            bm25s_version=version("bm25s"),
            numpy_version=np.__version__,
            rows=tuple((i, digest(text.encode())) for i, text in corpus.texts.items()),
            documents=len(corpus.texts),
            checksums={name: digest(data) for name, data in payloads.items()},
        )


class Postings(BaseModel):
    """BM25's sparse columns, with a stable token order and no pickle loader."""

    model_config = ConfigDict(extra="forbid", strict=True)
    vocabulary: list[str]
    offsets: list[NonNegativeInt]
    indices: list[NonNegativeInt]
    weights: list[FiniteFloat]

    @classmethod
    def build(cls, corpus: Corpus) -> Postings:
        documents = [tokens(text) for text in corpus.texts.values()]
        vocabulary = sorted({word for doc in documents for word in doc})
        ids = {word: i for i, word in enumerate(vocabulary)}
        matrix = bm25s.BM25(
            method="lucene", k1=1.5, b=0.75, csc_backend="numpy"
        ).build_index_from_ids(
            list(ids.values()),
            [[ids[word] for word in doc] for doc in documents],
            show_progress=False,
        )
        return cls(
            vocabulary=vocabulary,
            offsets=matrix["indptr"].tolist(),
            indices=matrix["indices"].tolist(),
            weights=matrix["data"].tolist(),
        )

    def restore(self, manifest: Manifest, corpus: Corpus) -> bm25s.BM25:
        # Check membership against the verified text independently of the file hash.
        documents: dict[str, list[int]] = {}
        for row, text in enumerate(corpus.texts.values()):
            for word in set(tokens(text)):
                documents.setdefault(word, []).append(row)
        if (
            not self.vocabulary
            or self.vocabulary != sorted(documents)
            or len(self.offsets) != len(self.vocabulary) + 1
            or self.offsets[0] != 0
            or self.offsets[-1] != len(self.indices)
            or len(self.indices) != len(self.weights)
            or any(not 0 < w <= np.finfo(np.float32).max for w in self.weights)
            or any(
                self.indices[self.offsets[i] : self.offsets[i + 1]] != documents[word]
                for i, word in enumerate(self.vocabulary)
            )
        ):
            raise SearchError("Invalid BM25 postings.")
        model = bm25s.BM25(
            method=manifest.method, k1=manifest.k1, b=manifest.b, csc_backend="numpy"
        )
        model.nonoccurrence_array = None  # Lucene scores absent terms as zero.
        model.vocab_dict = {word: i for i, word in enumerate(self.vocabulary)}
        model.scores = {
            "data": np.asarray(self.weights, dtype=np.float32),
            "indices": np.asarray(self.indices, dtype=np.int32),
            "indptr": np.asarray(self.offsets, dtype=np.int64),
            "num_docs": manifest.documents,
        }
        return model


@dataclass(frozen=True)
class Collection:
    catalog: Catalog
    manifest: Manifest
    keyword: bm25s.BM25
    vectors: NDArray[np.float32] | None

    @classmethod
    def read(
        cls,
        corpus: Corpus,
        directory: Path,
        *,
        require_vectors: bool = False,
        profile: EmbeddingProfile | None = None,
    ) -> Collection:
        try:
            manifest = Manifest.model_validate_json(
                _read(directory / "manifest.json", 1024**2)
            )
            payloads = {"bm25.json": _read(directory / "bm25.json", 16 * 1024**2)}
            vectors = None
            if manifest.embedding:
                shape = (len(corpus.texts), manifest.embedding.dimensions)
                data = _read(directory / "vectors.f32", 4 * shape[0] * shape[1])
                payloads["vectors.f32"] = data
                vectors = np.frombuffer(data, dtype="<f4").reshape(shape)
                if not np.allclose(np.linalg.norm(vectors, axis=1), 1, atol=1e-6):
                    raise SearchError("Invalid embedding vectors.")
            elif require_vectors:
                raise SearchError(
                    "A complete hybrid index is required. Choose a fresh directory."
                )
            if set(Manifest.model_fields) - manifest.model_fields_set - {
                "embedding"
            } or manifest != Manifest.create(corpus, payloads, vectors, profile):
                raise SearchError("Incompatible or corrupt search collection.")
            postings = Postings.model_validate_json(payloads["bm25.json"])
            return cls(
                corpus.catalog, manifest, postings.restore(manifest, corpus), vectors
            )
        except ValueError as exc:
            raise SearchError("Invalid search collection.") from exc


def publish(
    corpus: Corpus,
    directory: Path,
    vectors: NDArray[np.float32] | None = None,
    *,
    profile: EmbeddingProfile | None = None,
) -> Manifest:
    if directory.exists():
        return Collection.read(
            corpus, directory, require_vectors=vectors is not None, profile=profile
        ).manifest
    payloads = {"bm25.json": Postings.build(corpus).model_dump_json().encode()}
    if vectors is not None:
        vectors = vectors.astype("<f4", copy=False)
        payloads["vectors.f32"] = vectors.tobytes()
    manifest = Manifest.create(corpus, payloads, vectors, profile)
    try:
        directory.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=directory.parent) as temporary:
            stage = Path(temporary)
            for name, data in payloads.items():
                (stage / name).write_bytes(data)
            (stage / "manifest.json").write_text(
                manifest.model_dump_json() + "\n", encoding="utf-8"
            )
            Collection.read(corpus, stage, profile=profile)
            stage.rename(directory)
    except OSError as exc:
        raise SearchError(
            "Cannot publish index. Choose a fresh writable directory."
        ) from exc
    return manifest
