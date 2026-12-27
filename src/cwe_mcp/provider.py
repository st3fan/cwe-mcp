"""Operator-selected inference destination, shared by both SDK clients."""

import os
import re
from typing import Literal, Self

import httpx2
from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

OPENAI = "https://api.openai.com/v1"
LOCAL_MODEL = r"[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*"


class Provider(BaseSettings):
    model_config = SettingsConfigDict(hide_input_in_errors=True)
    provider: Literal["openai", "omlx"] = Field(
        default="openai", validation_alias="CWE_MCP_PROVIDER", exclude=True
    )
    openai_api_key: SecretStr | None = Field(
        default=None, validation_alias="OPENAI_API_KEY", exclude=True, repr=False
    )
    omlx_api_key: SecretStr | None = Field(
        default=None, validation_alias="OMLX_API_KEY", exclude=True, repr=False
    )
    omlx_base_url: str = Field(
        default="", validation_alias="OMLX_BASE_URL", exclude=True, repr=False
    )

    @model_validator(mode="after")
    def check_destination(self) -> Self:
        if self.provider == "openai":
            return self
        raw = self.omlx_base_url.removesuffix("/")
        if not re.fullmatch(
            r"https?://(?:[\w.-]+|\[[0-9a-fA-F:]+\])(?::\d+)?/v1", raw, re.ASCII
        ):
            raise ValueError("Expected an oMLX API base ending in /v1")
        try:
            url = httpx2.URL(raw)
        except httpx2.InvalidURL:
            raise ValueError("Invalid oMLX endpoint") from None
        host = url.host.rstrip(".")
        if (
            not host
            or host == "openai.com"
            or host.endswith(".openai.com")
            or (url.port is not None and not 1 <= url.port <= 65535)
            or (
                url.scheme != "https"
                and host
                not in {"127.0.0.1", "::1", "localhost", "host.docker.internal"}
            )
        ):
            raise ValueError("Use a trusted oMLX endpoint with HTTPS")
        self.omlx_base_url = str(url)
        if (
            not self.omlx_api_key
            or not self.omlx_api_key.get_secret_value().strip()
            or self.omlx_api_key == self.openai_api_key
            or os.getenv("OPENAI_CUSTOM_HEADERS")
        ):
            raise ValueError(
                "Use separate oMLX credentials without SDK header overrides"
            )
        return self

    @property
    def base_url(self) -> str:
        return self.omlx_base_url if self.provider == "omlx" else OPENAI

    @property
    def key(self) -> SecretStr | None:
        return self.omlx_api_key if self.provider == "omlx" else self.openai_api_key

    @property
    def destination(self) -> str:
        return "the operator’s oMLX server" if self.provider == "omlx" else "OpenAI"

    def guard(
        self, request: httpx2.Request, route: Literal["embeddings", "responses"]
    ) -> None:
        if request.method != "POST" or str(request.url) != f"{self.base_url}/{route}":
            raise ValueError("Unexpected inference destination")
        if self.provider == "omlx":
            for name in ("OpenAI-Organization", "OpenAI-Project"):
                request.headers.pop(name, None)


class EmbeddingProfile(Provider):
    model_config = SettingsConfigDict(env_prefix="CWE_MCP_EMBEDDING_")
    model: str = Field(default="text-embedding-3-small", max_length=256)
    dimensions: int = Field(default=1536, ge=1, le=4096)
    revision: str | None = Field(
        default=None, pattern=r"^[A-Za-z0-9._-]{1,128}$", exclude_if=lambda v: v is None
    )
    max_input_tokens: int | None = Field(
        default=None, gt=0, exclude_if=lambda v: v is None
    )

    @model_validator(mode="after")
    def check_model(self) -> Self:
        if self.provider == "omlx":
            if (
                "model" not in self.model_fields_set
                or not re.fullmatch(LOCAL_MODEL, self.model)
                or not self.revision
            ):
                raise ValueError("Specify an oMLX embedding model and revision")
            if "dimensions" not in self.model_fields_set:
                self.dimensions = 1024
            if self.max_input_tokens is None:
                self.max_input_tokens = 8192
        elif (
            self.model != "text-embedding-3-small"
            or self.dimensions != 1536
            or self.revision
            or self.max_input_tokens
        ):
            raise ValueError("Incompatible OpenAI embedding settings")
        return self
