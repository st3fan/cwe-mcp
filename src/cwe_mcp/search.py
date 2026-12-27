"""Rank catalog entries without making a mapping decision."""

import re
from dataclasses import dataclass
from fractions import Fraction
from typing import Literal

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel

from .catalog import Catalog, Eligibility, MappingNotes, Weakness
from .index import Collection, SearchError, normalize, tokens

MAX_QUERY_BYTES = 4096
type Mode = Literal["keyword", "semantic", "hybrid", "expanded"]


class Traversal(BaseModel, frozen=True):
    seed: int
    view: Literal[1000] = 1000
    relation: Literal["ChildOf"] = "ChildOf"
    direction: Literal["forward", "reverse"]


class Hit(BaseModel):
    id: int
    name: str
    kind: str
    status: str
    eligibility: Eligibility
    url: str
    rank: int
    sources: list[str]
    channel_ranks: dict[str, int]
    traversal: list[Traversal]
    mapping: MappingNotes


class Results(BaseModel):
    version: str
    truncated: bool
    hits: list[Hit]


@dataclass(frozen=True)
class Query:
    text: str
    identifier: int | None

    @classmethod
    def parse(cls, raw: str) -> Query:
        if not raw.strip() or len(raw.encode()) > MAX_QUERY_BYTES or "\0" in raw:
            raise SearchError("Expected a nonempty query of at most 4096 UTF-8 bytes.")
        text = normalize(raw)
        match = re.fullmatch(r"(?:cwe-)?([0-9]{1,10})", text.casefold())
        return cls(text, int(match[1]) if match else None)

    @property
    def needs_vector(self) -> bool:
        return self.identifier is None and bool(tokens(self.text))


def _neighbors(catalog: Catalog, seeds: list[int]) -> dict[int, list[Traversal]]:
    paths: dict[int, list[Traversal]] = {}
    for child, entry in catalog.entries.items():
        for edge in entry.relationships:
            if edge.view_id != 1000 or edge.nature != "ChildOf":
                continue
            parent = edge.target_id
            if child in seeds and parent not in seeds:
                neighbor, path = parent, Traversal(seed=child, direction="forward")
            elif parent in seeds and child not in seeds:
                neighbor, path = child, Traversal(seed=parent, direction="reverse")
            else:
                continue
            if neighbor not in paths and len(paths) == 50:
                continue
            if path not in paths.setdefault(neighbor, []):
                paths[neighbor].append(path)
    return paths


def _ranks(
    channels: dict[str, list[int]], allowed: set[int]
) -> dict[int, dict[str, int]]:
    ranks: dict[int, dict[str, int]] = {}
    for name, ids in channels.items():
        for rank, number in enumerate((i for i in ids if i in allowed), 1):
            ranks.setdefault(number, {})[name] = rank
    return ranks


def _order(
    ranks: dict[int, dict[str, int]],
    exact: dict[int, str],
    paths: dict[int, list[Traversal]],
) -> list[int]:
    scores = {}
    for i, positions in ranks.items():
        # Equal reciprocal sums must reach the numeric ID tie-break exactly.
        score = sum(
            Fraction(1, 60 + rank)
            for rank in positions.values()
            if rank <= 50 or i in paths
        )
        if score:
            scores[i] = score * Fraction(5, 4) if i in paths else score
    return sorted(exact) + sorted(
        scores.keys() - exact.keys(), key=lambda i: (-scores[i], i)
    )


def _validate_options(mode: Mode, limit: int) -> None:
    if mode not in ("keyword", "semantic", "hybrid", "expanded"):
        raise SearchError("Unsupported search mode.")
    if not 1 <= limit <= 50:
        raise SearchError("Expected a result limit between 1 and 50.")


def rank(
    collection: Collection,
    query: Query,
    mode: Mode,
    limit: int,
    *,
    candidates: bool,
    vector: NDArray[np.float32] | None = None,
) -> Results:
    """Rank one query with an optional precomputed embedding shared across methods."""
    _validate_options(mode, limit)
    catalog = collection.catalog
    text = query.text.casefold()
    exact: dict[int, str] = {}
    channels: dict[str, list[int]] = {}
    if query.identifier is not None:
        if query.identifier in catalog.entries:
            exact[query.identifier] = "id"
    else:
        for number, entry in catalog.entries.items():
            if normalize(entry.name).casefold() == text:
                exact[number] = "name"
            elif isinstance(entry, Weakness) and any(
                normalize(t.term).casefold() == text for t in entry.alternate_terms
            ):
                exact[number] = "alias"
        if query.needs_vector:
            if mode != "semantic":
                weights = collection.keyword.get_scores(tokens(text))
                channels["keyword"] = _sorted_ids(collection, weights, 0.0)
            if mode != "keyword":
                if collection.vectors is None or vector is None:
                    raise SearchError(
                        "Semantic ranking requires a hybrid index and query vector."
                    )
                channels["semantic"] = _sorted_ids(
                    collection, collection.vectors @ vector, 0.35
                )

    paths: dict[int, list[Traversal]] = {}
    if mode == "expanded":
        weaknesses = {i for i, e in catalog.entries.items() if isinstance(e, Weakness)}
        seeds = _order(
            _ranks(channels, weaknesses),
            {i: s for i, s in exact.items() if i in weaknesses},
            {},
        )[:5]
        paths = _neighbors(catalog, seeds)
    allowed = {
        i
        for i, e in catalog.entries.items()
        if not candidates or e.eligibility != "excluded"
    }
    ranks = _ranks(channels, allowed)
    exact = {i: s for i, s in exact.items() if i in allowed}
    ordered = _order(ranks, exact, paths)
    hits = []
    for position, number in enumerate(ordered[:limit], 1):
        lookup = catalog.lookup(number)
        assert lookup is not None
        record = lookup.record
        sources = [exact[number]] if number in exact else []
        channel_ranks = ranks.get(number, {})
        sources.extend(
            name for name, r in channel_ranks.items() if r <= 50 or number in paths
        )
        if number in paths:
            sources.append("hierarchy")
        hits.append(
            Hit(
                id=number,
                name=record.name,
                kind=record.kind,
                status=record.status,
                eligibility=lookup.eligibility,
                url=lookup.url,
                rank=position,
                sources=sources,
                channel_ranks=channel_ranks,
                traversal=paths.get(number, []),
                mapping=record.mapping,
            )
        )
    return Results(
        version=catalog.version,
        truncated=len(ranks.keys() | exact.keys()) > limit,
        hits=hits,
    )


def _sorted_ids(
    collection: Collection, weights: NDArray[np.float32], threshold: float
) -> list[int]:
    scores = {
        i: float(w)
        for (i, _), w in zip(collection.manifest.rows, weights, strict=True)
        if w > threshold
    }
    return sorted(scores, key=lambda i: (-scores[i], i))


async def search(
    collection: Collection,
    raw: str,
    limit: int = 10,
    mode: Mode = "keyword",
    *,
    candidates: bool = False,
) -> Results:
    query = Query.parse(raw)
    _validate_options(mode, limit)
    vector = None
    if mode in ("semantic", "hybrid", "expanded") and query.needs_vector:
        from .embeddings import Settings, session

        if collection.vectors is None:
            raise SearchError("A complete hybrid index is required.")
        async with session(Settings.read()) as provider:
            vector = await provider.query(collection, query.text)
    return rank(collection, query, mode, limit, candidates=candidates, vector=vector)
