"""The optional, same-origin HTML interface. No MCP messages or credentials."""

import asyncio
import re
import sys
from base64 import b64encode
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import parse_qsl, urlsplit

import anyio
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from starlette.requests import ClientDisconnect, Request
from starlette.responses import HTMLResponse, Response

from .classification import ClassificationError, Report
from .classifier import Classifier
from .search import MAX_QUERY_BYTES
from .web_limits import AnonymousAccess, RateLimited, WebSettings

MAX_BODY = 16 * 1024
TEMPLATES = Path(__file__).with_name("templates")
FAILURE_MESSAGES = {
    code: f"Web classification failed: {code}."
    for code in (
        "retrieval_failure",
        "provider_failure",
        "invalid_output",
        "limit_reached",
        "configuration_error",
    )
}


async def read_report(request: Request) -> Report:
    body = bytearray()
    async with asyncio.timeout(10):
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_BODY:
                raise OverflowError
            body.extend(chunk)
    # parse_qsl otherwise accepts malformed escapes as literal report text.
    if re.search(rb"%(?![0-9a-fA-F]{2})", body):
        raise ValueError
    ((key, description),) = parse_qsl(
        body.decode("ascii"), strict_parsing=True, errors="strict", max_num_fields=1
    )
    if key != "description" or len(description.encode()) > MAX_QUERY_BYTES:
        raise ValueError
    return Report(description=description)


class WebPage:
    def __init__(
        self, classifier: Classifier, settings: WebSettings, release: str
    ) -> None:
        self.access = AnonymousAccess(classifier, settings)
        self.release = release
        templates = Environment(
            loader=FileSystemLoader(TEMPLATES),
            autoescape=True,
            undefined=StrictUndefined,
        )
        self.page = templates.get_template("page.html")
        self.result = templates.get_template("result.html")
        self.art = b64encode((TEMPLATES / "route.webp").read_bytes()).decode("ascii")

    async def handle(self, request: Request, host: str) -> Response:
        nonce = token_urlsafe()
        origins = request.headers.getlist("origin")
        allowed = {f"https://{host}"}
        if urlsplit("//" + host).hostname in ("localhost", "127.0.0.1", "::1"):
            allowed.add(f"http://{host}")
        if (origins or request.method == "POST") and (
            len(origins) != 1 or origins[0] not in allowed
        ):
            return Response(status_code=403)
        if request.method == "GET":
            response: Response = HTMLResponse(
                self.page.render(
                    nonce=nonce,
                    art=self.art,
                    limit=MAX_QUERY_BYTES,
                    destination=self.access.classifier.embedding.destination,
                    cache_enabled=self.access.classifier.cache_enabled,
                    version=self.access.classifier.collection.catalog.version,
                    release=self.release,
                )
            )
        else:
            response = await self.submit(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": (
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
                    "form-action 'none'; connect-src 'self'; img-src data:; "
                    f"style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'"
                ),
            }
        )
        return response

    async def submit(self, request: Request) -> Response:
        types = request.headers.getlist("content-type")
        if (
            len(types) != 1
            or not re.fullmatch(
                r"application/x-www-form-urlencoded(?:;\s*charset=utf-8)?",
                types[0],
                re.IGNORECASE,
            )
            or "content-encoding" in request.headers
        ):
            return Response(status_code=415)
        try:
            report = await read_report(request)
        except OverflowError:
            return Response(status_code=413)
        except ValueError:
            return Response(status_code=400)
        except TimeoutError, ClientDisconnect:
            return Response(status_code=408)

        # The body is consumed. Only a disconnect can follow it on this stream.
        async def watch_disconnect() -> None:
            while (await request.receive())["type"] != "http.disconnect":
                pass
            group.cancel_scope.cancel()

        async with anyio.create_task_group() as group:
            group.start_soon(watch_disconnect)
            try:
                result = await self.access.classify(report)
                return HTMLResponse(self.result.render(result=result))
            except RateLimited as exc:
                return Response(
                    status_code=429, headers={"Retry-After": str(exc.retry_after)}
                )
            except ClassificationError as exc:
                if exc.code == "busy":
                    return Response(status_code=503)
                # Serve disables general logging. Never print exception text or request data.
                message = FAILURE_MESSAGES.get(
                    exc.code, "Web classification failed: unknown."
                )
                print(message, file=sys.stderr)
                return Response(status_code=502)
            finally:
                group.cancel_scope.cancel()
        return Response(status_code=408)
