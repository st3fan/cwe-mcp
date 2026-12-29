"""Stateless MCP over HTTP. The access boundary also covers health and routing errors."""

import re
from hmac import compare_digest
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit

import uvicorn
from fastmcp import FastMCP
from pydantic import Field, Json, SecretStr, ValidationInfo, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import Receive, Scope, Send

from .classifier import Classifier
from .provider import Provider
from .server import MAX_MESSAGE_BYTES
from .web import WebPage
from .web_limits import WebSettings


class HTTPSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CWE_MCP_", hide_input_in_errors=True)

    bearer_token: SecretStr
    http_host: IPv4Address | IPv6Address = IPv4Address("127.0.0.1")
    http_port: int = Field(default=8000, ge=1, le=65535)
    # Decode JSON at the field so malformed input retains its setting name.
    # The defaults are already decoded tuples.
    http_allowed_hosts: Json[tuple[str, ...]] = Field(
        default=("127.0.0.1", "localhost", "[::1]"), validate_default=False
    )
    http_allowed_origins: Json[tuple[str, ...]] = Field(
        default=(), validate_default=False
    )

    @field_validator("bearer_token")
    @classmethod
    def check_token(cls, token: SecretStr) -> SecretStr:
        provider = Provider()
        if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token.get_secret_value()) or (
            token in (provider.openai_api_key, provider.omlx_api_key)
        ):
            raise ValueError("Supply a distinct bearer token")
        return token

    @field_validator("http_allowed_hosts", "http_allowed_origins")
    @classmethod
    def check_access(
        cls, entries: tuple[str, ...], info: ValidationInfo
    ) -> tuple[str, ...]:
        hosts = info.field_name == "http_allowed_hosts"
        if hosts and not entries:
            raise ValueError("Supply at least one host")
        label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        authority = rf"(?:{label}(?:\.{label})*|\[[0-9a-fA-F:]+\])(?::[0-9]{{1,5}})?"
        pattern = authority if hosts else r"https?://" + authority
        for entry in entries:
            if not re.fullmatch(pattern, entry):
                raise ValueError("Use explicit hosts and origins")
            # urlsplit validates IPv6 literals and port range on access.
            if urlsplit("//" + entry if hosts else entry).port == 0:
                raise ValueError("Invalid port")
        return entries


def run_http(
    server: FastMCP,
    classifier: Classifier,
    settings: HTTPSettings,
    web: WebSettings,
    release: str,
) -> None:
    page = WebPage(classifier, web, release) if web.enabled else None
    token = settings.bearer_token.get_secret_value().encode()
    hosts = {host.lower() for host in settings.http_allowed_hosts}
    hosts |= {
        f"{host}:{settings.http_port}"
        for host in hosts
        if urlsplit("//" + host).port is None
    }
    mcp = server.http_app(
        path="/mcp",
        stateless_http=True,
        json_response=False,  # Request-scoped streams propagate disconnects.
        max_request_body_size=MAX_MESSAGE_BYTES,
        # Validate exact authorities and origins outside the entire router.
        host_origin_protection=False,
    )

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await mcp(scope, receive, send)
            return
        headers = Headers(scope=scope)
        auth = headers.getlist("authorization")
        scheme, _, value = auth[0].partition(" ") if len(auth) == 1 else ("", "", "")
        host = headers.getlist("host")
        origins = headers.getlist("origin")
        trusted_host = len(host) == 1 and host[0].lower() in hosts
        if page and scope["path"] == "/" and scope["method"] in ("GET", "POST"):
            if trusted_host:
                response = await page.handle(Request(scope, receive), host[0].lower())
            else:
                response = Response(status_code=403)
        elif scheme.lower() != "bearer" or not compare_digest(
            value.encode("latin-1"), token
        ):
            response = Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
        elif not trusted_host or (
            origins
            and (len(origins) != 1 or origins[0] not in settings.http_allowed_origins)
        ):
            response = Response(status_code=403)
        elif scope["path"] == "/healthz" and scope["method"] == "GET":
            response = Response("ready", media_type="text/plain")
        else:
            scope["headers"] = [
                (k, v) for k, v in scope["headers"] if k != b"authorization"
            ]
            await mcp(scope, receive, send)
            return
        await response(scope, receive, send)

    uvicorn.run(
        app,
        host=str(settings.http_host),
        port=settings.http_port,
        lifespan="on",
        proxy_headers=False,
        access_log=False,
        log_config=None,
        ws="none",
    )
