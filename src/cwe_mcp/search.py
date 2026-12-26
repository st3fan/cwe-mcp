"""Rank catalog entries without making a mapping decision."""

import re

from pydantic import BaseModel

from .catalog import Eligibility, Weakness
from .index import Collection, SearchError, normalize, tokens

MAX_QUERY_BYTES = 4096


class Hit(BaseModel):
    id: int
    name: str
    kind: str
    status: str
    eligibility: Eligibility
    url: str
    rank: int
    sources: list[str]


class Results(BaseModel):
    version: str
    truncated: bool
    hits: list[Hit]


def search(collection: Collection, query: str, limit: int = 10) -> Results:
    if not 1 <= limit <= 50:
        raise SearchError("Expected a result limit between 1 and 50.")
    if not query.strip() or len(query.encode()) > MAX_QUERY_BYTES or "\0" in query:
        raise SearchError("Expected a nonempty query of at most 4096 UTF-8 bytes.")
    catalog = collection.catalog
    text = normalize(query).casefold()
    identifier = re.fullmatch(r"(?:cwe-)?([0-9]{1,10})", text)
    sources: dict[int, list[str]] = {}
    scores: dict[int, float] = {}
    if identifier:
        number = int(identifier[1])
        if number in catalog.entries:
            sources[number] = ["id"]
    else:
        words = tokens(text)
        if words:
            weights = collection.keyword.get_scores(words)
            scores = {
                i: float(w)
                for (i, _), w in zip(collection.manifest.rows, weights, strict=True)
                if w > 0
            }
        for number, entry in catalog.entries.items():
            if normalize(entry.name).casefold() == text:
                sources[number] = ["name"]
            elif isinstance(entry, Weakness) and any(
                normalize(t.term).casefold() == text for t in entry.alternate_terms
            ):
                sources[number] = ["alias"]
        for number in sorted(scores, key=lambda i: (-scores[i], i)):
            sources.setdefault(number, []).append("keyword")
    hits = []
    for rank, number in enumerate(list(sources)[:limit], 1):
        lookup = catalog.lookup(number)
        assert lookup is not None
        record = lookup.record
        hits.append(
            Hit(
                id=number,
                name=record.name,
                kind=record.kind,
                status=record.status,
                eligibility=lookup.eligibility,
                url=lookup.url,
                rank=rank,
                sources=sources[number],
            )
        )
    return Results(version=catalog.version, truncated=len(sources) > limit, hits=hits)
