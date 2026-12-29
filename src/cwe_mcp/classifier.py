"""Transport-independent classification against one verified collection."""

import asyncio
import json
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from hashlib import sha256

from pydantic import ValidationError

from . import embeddings
from .catalog import Catalog, Weakness
from .classification import (
    Abstention,
    Answer,
    ClassificationError,
    NoCandidates,
    Report,
    Result,
)
from .index import Collection, SearchError
from .reasoning import Reasoner, Settings
from .search import Query, rank


async def retrieve(
    collection: Collection, provider: embeddings.Session, report: Report
) -> tuple[int, ...]:
    query = Query.parse(report.query)
    try:
        vector = (
            await provider.query(collection, query.text) if query.needs_vector else None
        )
        results = rank(collection, query, "hybrid", 10, candidates=True, vector=vector)
    except embeddings.EmbeddingLimit:
        raise ClassificationError("limit_reached") from None
    except SearchError:
        raise ClassificationError("retrieval_failure") from None
    return tuple(hit.id for hit in results.hits)


def grounded_input(
    catalog: Catalog, report: Report, candidates: tuple[int, ...]
) -> str:
    evidence = []
    for number in candidates:
        entry = catalog.entries[number]
        assert isinstance(entry, Weakness)
        item = entry.model_dump(
            include={"id", "name", "abstraction", "description", "mapping"}
        )
        item["relationships"] = [
            edge.model_dump(include={"nature", "target_id", "view_id"})
            for edge in entry.relationships
            if edge.target_id in candidates
        ]
        evidence.append(item)
    return json.dumps(
        {**report.model_dump(), "candidates": evidence},
        ensure_ascii=False,
        separators=(",", ":"),
    )


async def classify_candidates(
    reasoner: Reasoner, catalog: Catalog, report: Report, candidates: tuple[int, ...]
) -> Answer | Abstention:
    proposal = await reasoner.decide(grounded_input(catalog, report, candidates))
    return proposal.validate_mapping(catalog, candidates)


class Classifier:
    """Share paid capacity across interfaces for one verified collection."""

    def __init__(self, collection: Collection, *, cache_enabled: bool = False) -> None:
        if collection.vectors is None:
            raise ClassificationError("retrieval_failure")
        self.collection = collection
        self.cache_enabled = cache_enabled
        try:
            self.settings = Settings.model_validate({})
            self.embedding = embeddings.Settings.read()
        except ValidationError, SearchError:
            raise ClassificationError("configuration_error") from None
        # Paid searches and classifications share this process-wide capacity.
        self.paid_slots = asyncio.Semaphore(self.settings.concurrency)

    def for_interface(self) -> Callable[[Report], Awaitable[Result]]:
        """Bind a private result cache to this interface and collection."""
        if not self.cache_enabled:
            return self.classify
        results: OrderedDict[bytes, Result] = OrderedDict()

        async def classify(report: Report) -> Result:
            # The joined retrieval query loses the boundary between fields.
            key = sha256(report.model_dump_json().encode()).digest()
            if key not in results:
                results[key] = await self.classify(report)
            results.move_to_end(key)
            if len(results) > 128:
                results.popitem(last=False)
            return results[key]

        return classify

    async def classify(self, report: Report) -> Result:
        if self.paid_slots.locked():
            raise ClassificationError("busy")
        async with self.paid_slots:
            reasoner = Reasoner(self.settings)
            try:
                async with asyncio.timeout(self.settings.max_seconds):
                    async with embeddings.session(self.embedding) as provider:
                        candidates = await retrieve(self.collection, provider, report)
                    if not candidates:
                        return NoCandidates(
                            catalog_version=self.collection.catalog.version
                        )
                    return await classify_candidates(
                        reasoner, self.collection.catalog, report, candidates
                    )
            except TimeoutError, embeddings.EmbeddingLimit:
                raise ClassificationError("limit_reached") from None
            except SearchError:
                raise ClassificationError("configuration_error") from None
