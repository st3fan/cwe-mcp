"""Process-local admission for anonymous classification. Keep only timestamps."""

from collections import deque
from math import ceil
from time import monotonic

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from .classification import ClassificationError, Report, Result
from .classifier import Classifier


class WebSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CWE_MCP_WEB_", hide_input_in_errors=True
    )

    enabled: bool = False
    max_per_10_minutes: int = Field(default=5, ge=1, le=100_000)
    max_per_day: int = Field(default=50, ge=1, le=100_000)
    concurrency: int = Field(default=1, ge=1, le=16)


class RateLimited(Exception):
    def __init__(self, retry_after: int) -> None:
        self.retry_after = retry_after


class AnonymousAccess:
    def __init__(self, classifier: Classifier, settings: WebSettings) -> None:
        self.classifier = classifier
        self._classify = classifier.for_interface()
        self.settings = settings
        self.attempts: deque[float] = deque(maxlen=settings.max_per_day)
        self.active = 0

    async def classify(self, report: Report) -> Result:
        # No suspension between checking capacity, reserving quota and entering
        # the classifier. All HTTP requests run on the same event loop.
        now = monotonic()
        retry_at = now
        for limit, seconds in (
            (self.settings.max_per_10_minutes, 600),
            (self.settings.max_per_day, 86_400),
        ):
            if len(self.attempts) >= limit:
                retry_at = max(retry_at, self.attempts[-limit] + seconds)
        if retry_at > now:
            raise RateLimited(ceil(retry_at - now))
        if (
            self.active >= self.settings.concurrency
            or self.classifier.paid_slots.locked()
        ):
            raise ClassificationError("busy")
        self.attempts.append(now)
        self.active += 1
        try:
            return await self._classify(report)
        finally:
            self.active -= 1
