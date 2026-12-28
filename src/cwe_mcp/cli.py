import asyncio
import json
import logging
import os
import re
import sys
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Literal

import typer
from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .catalog import parse_identifier
from .catalog_store import RELEASE, CatalogError, build_catalog, load_catalog
from .evaluation import DatasetError, Split, check_dataset
from .scoring import Run, score_runs

if TYPE_CHECKING:
    from .index import Corpus

app = typer.Typer(add_completion=False)
catalog = typer.Typer(help="Build and query the local CWE catalog.")
app.add_typer(catalog, name="catalog")
index = typer.Typer(help="Build local search indexes.")
app.add_typer(index, name="index")
evaluation = typer.Typer(help="Check cases, collect predictions and compare runs.")
app.add_typer(evaluation, name="eval")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CWE_MCP_")

    catalog_dir: Path = Field(
        default_factory=lambda: Path.home() / ".local/share/cwe-mcp/catalog"
    )

    @field_validator("catalog_dir")
    @classmethod
    def absolute_directory(cls, path: Path) -> Path:
        if not path.is_absolute() or (path.exists() and not path.is_dir()):
            raise ValueError("Expected an absolute directory path")
        return path


def _catalog_root(version: str) -> Path:
    if version != RELEASE.version:
        raise typer.BadParameter(
            f"Supported CWE version: {RELEASE.version}", param_hint="--version"
        )
    try:
        return Settings().catalog_dir
    except (ValidationError, RuntimeError) as exc:
        typer.echo("Set CWE_MCP_CATALOG_DIR to an absolute directory path.", err=True)
        raise typer.Exit(1) from exc


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    show_version: Annotated[
        bool, typer.Option("--version", help="Show the installed version and exit.")
    ] = False,
) -> None:
    """Work with the Common Weakness Enumeration (CWE)."""
    if show_version:
        typer.echo(f"cwe-mcp {version('cwe-mcp')}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())


@catalog.command()
def build(
    version: Annotated[str, typer.Option("--version", help="CWE release to download.")],
) -> None:
    """Download, verify and install a pinned MITRE release."""
    root = _catalog_root(version)
    try:
        manifest = asyncio.run(build_catalog(root))
    except CatalogError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(manifest.model_dump_json(indent=2))


@catalog.command()
def get(
    identifier: Annotated[
        str, typer.Argument(help="CWE identifier, e.g. CWE-79 or 79.")
    ],
    version: Annotated[
        str, typer.Option("--version", help="Local CWE release.")
    ] = RELEASE.version,
) -> None:
    """Look up a CWE entry offline and print JSON."""
    root = _catalog_root(version)
    try:
        number = parse_identifier(identifier)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    try:
        result = load_catalog(root / version).lookup(number)
    except CatalogError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    if result is None:
        typer.echo(f"Unknown CWE identifier in release {version}.", err=True)
        raise typer.Exit(1)
    typer.echo(result.model_dump_json(indent=2))


def _serve_setting_error(exc: ValidationError) -> str:
    # Only report known settings. Even a validator's message can contain input.
    error = exc.errors(include_input=False, include_context=False, include_url=False)[0]
    field = error["loc"][0] if error["loc"] else None
    kind = error["type"]
    hints = {
        "bearer_token": (
            "BEARER_TOKEN: use a random token distinct from provider keys "
            "(for example, 64 hex digits), without the Bearer prefix"
        ),
        "http_host": "HTTP_HOST: expected an IPv4 or IPv6 address",
        "http_port": "HTTP_PORT: expected an integer from 1 to 65535",
        "http_allowed_hosts": (
            "HTTP_ALLOWED_HOSTS: use at least one hostname or IP address "
            "with optional port (1 to 65535), without a scheme or path"
        ),
        "http_allowed_origins": (
            "HTTP_ALLOWED_ORIGINS: use exact HTTP or HTTPS origins "
            "with optional port (1 to 65535), without a path"
        ),
        "enabled": "WEB_ENABLED: expected true or false",
        "max_per_day": "WEB_MAX_PER_DAY: expected an integer from 1 to 100000",
        "max_per_10_minutes": "WEB_MAX_PER_10_MINUTES: expected an integer from 1 to 100000",
        "concurrency": "WEB_CONCURRENCY: expected an integer from 1 to 16",
        "tool_concurrency": "TOOL_CONCURRENCY: expected an integer from 1 to 128",
        "classification_cache_enabled": "CLASSIFICATION_CACHE_ENABLED: expected true or false",
        "check_models_on_startup": "CHECK_MODELS_ON_STARTUP: expected true or false",
        "index_on_startup": "INDEX_ON_STARTUP: expected true or false",
    }
    if not isinstance(field, str) or field not in hints:
        return "Invalid MCP server settings."
    if field == "bearer_token" and kind == "missing":
        return "CWE_MCP_BEARER_TOKEN: required for HTTP transport."
    if (
        field in ("http_allowed_hosts", "http_allowed_origins")
        and kind != "value_error"
    ):
        return f"CWE_MCP_{field.upper()}: expected a JSON array of strings."
    return f"CWE_MCP_{hints[field]}."


@app.command()
def serve() -> None:
    """Run MCP over stdio or authenticated Streamable HTTP."""
    build = Path(__file__).with_name("build.txt")
    revision, release = "", ""
    if build.is_file():
        revision, _, release = build.read_text().rstrip("\n").partition("\n")
    identity = f"package {version('cwe-mcp')}"
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release):
        identity += f", release {release}"
    if re.fullmatch(r"[0-9a-f]{40}", revision):
        identity += f", git {revision[:12]}"
    typer.echo(f"INFO Starting cwe-mcp ({identity})", err=True)
    transport = os.getenv("CWE_MCP_TRANSPORT", "stdio")
    if transport not in ("stdio", "http"):
        raise typer.BadParameter("Set CWE_MCP_TRANSPORT to stdio or http.")
    # FastMCP initializes settings, logs and tracing at import time. Keep SDK
    # diagnostics (including malformed messages) out of this dedicated process.
    os.environ.update(
        FASTMCP_ENV_FILE="",
        FASTMCP_LOG_ENABLED="false",
        FASTMCP_TELEMETRY_MODE="off",
        FASTMCP_DEBUG="false",
        OTEL_SDK_DISABLED="true",
    )
    logging.disable(logging.CRITICAL)
    from .classification import ClassificationError
    from .classifier import Classifier
    from .embeddings import Settings as EmbeddingSettings
    from .embeddings import build as build_embeddings
    from .embeddings import check_previous_build
    from .index import Collection, SearchError

    try:
        from .server import run_stdio, tools, validate_startup
        from .startup import check_models, log_settings

        profile = EmbeddingSettings.read()
        limits, reasoning = validate_startup(profile)
        index = IndexSettings()
        http = web = None
        if transport == "http":
            from .server_http import HTTPSettings, run_http
            from .web_limits import WebSettings

            http = HTTPSettings.model_validate({})
            web = WebSettings()
        log_settings(profile, reasoning, limits, index.index_on_startup, http, web)
        corpus, directory = _index_paths(RELEASE.version)

        def read_index(reused: bool) -> Collection:
            try:
                collection = Collection.read(
                    corpus, directory, require_vectors=True, profile=profile
                )
            except SearchError:
                raise SearchError(
                    "Cannot verify hybrid collection. Restore a matching index or use a fresh volume."
                ) from None
            typer.echo(
                f"INFO Verified CWE {collection.catalog.version} hybrid index: "
                f"{'reused' if reused else 'built'}, {collection.manifest.documents} entries",
                err=True,
            )
            return collection

        collection = read_index(reused=True) if directory.exists() else None
        reference = None
        passed = True
        if limits.check_models_on_startup:
            passed, reference = asyncio.run(
                check_models(profile, reasoning, collection or corpus)
            )
            if not passed:
                typer.echo("ERROR Startup failed: model checks did not pass", err=True)
        else:
            typer.echo("INFO Model checks skipped (disabled)", err=True)
        if collection is None:
            typer.echo("INFO Checking hybrid index build status", err=True)
            check_previous_build(directory)
        if not passed:
            raise typer.Exit(1)
        if collection is None:
            if not index.index_on_startup:
                raise SearchError(
                    "Missing hybrid index. Mount a verified index, run index build "
                    "--version 5.1 --mode hybrid --live, or set CWE_MCP_INDEX_ON_STARTUP=true "
                    "with a persistent cache (provider charges may apply)."
                )
            result = asyncio.run(
                build_embeddings(
                    corpus, directory, live=True, startup=True, reference=reference
                )
            )
            collection = read_index(reused=bool(result["reused"]))
        classifier = Classifier(
            collection, cache_enabled=limits.classification_cache_enabled
        )
        server = tools(classifier, limits)
        typer.echo("INFO Startup checks completed", err=True)
        if http is not None and web is not None:
            run_http(server, classifier, http, web)
        else:
            asyncio.run(run_stdio(server))
    except CatalogError:
        typer.echo("Cannot verify the local CWE catalog.", err=True)
        raise typer.Exit(1) from None
    except ClassificationError as exc:
        typer.echo(
            f"{exc.code}: check embedding and reasoning settings and budgets.", err=True
        )
        raise typer.Exit(1) from None
    except SearchError as exc:
        typer.echo(f"ERROR {exc}", err=True)
        raise typer.Exit(1) from None
    except ValidationError as exc:
        typer.echo(_serve_setting_error(exc), err=True)
        raise typer.Exit(1) from None
    except typer.Exit:
        # Typer's explicit exit is also a RuntimeError, not an MCP failure.
        raise
    except ExceptionGroup, ValueError, RuntimeError, OSError:
        typer.echo("MCP server failed. Check settings and message size.", err=True)
        raise typer.Exit(1) from None


class IndexSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CWE_MCP_")
    index_dir: Path | None = None
    index_cache_dir: Path | None = None
    index_on_startup: bool = False


def _index_paths(version: str, *, keyword: bool = False) -> tuple[Corpus, Path]:
    from .embeddings import Settings as EmbeddingSettings
    from .index import Corpus, Manifest, SearchError

    root = _catalog_root(version)
    corpus = Corpus.read(root / version)
    try:
        settings = IndexSettings()
    except ValidationError:
        raise SearchError("Check CWE_MCP_INDEX settings.") from None
    directory = settings.index_dir or root / "indexes" / version
    if not settings.index_dir and settings.index_cache_dir and not keyword:
        directory = settings.index_cache_dir / Manifest.cache_key(
            corpus, EmbeddingSettings.read()
        )
    if not directory.is_absolute():
        raise typer.BadParameter(
            "Set CWE_MCP_INDEX_DIR or CWE_MCP_INDEX_CACHE_DIR to an absolute directory."
        )
    return corpus, directory


@index.command("build")
def build_index(
    version: Annotated[str, typer.Option("--version")],
    mode: Literal["keyword", "hybrid"] = "keyword",
    live: Annotated[
        bool,
        typer.Option(
            "--live",
            help="Send catalog rows to the selected provider (OpenAI by default, charges apply; oMLX when configured).",
        ),
    ] = False,
) -> None:
    """Build an immutable index from an installed catalog."""
    from .index import SearchError, publish

    try:
        corpus, directory = _index_paths(version, keyword=mode == "keyword")
        if mode == "hybrid":
            from .embeddings import build

            typer.echo(
                json.dumps(asyncio.run(build(corpus, directory, live)), indent=2)
            )
            return
        if live:
            raise typer.BadParameter("--live requires --mode hybrid.")
        manifest = publish(corpus, directory)
    except (CatalogError, SearchError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(manifest.model_dump_json())


@catalog.command()
def search(
    version: str = RELEASE.version,
    limit: Annotated[int, typer.Option(min=1, max=50)] = 10,
    mode: Annotated[
        Literal["keyword", "semantic", "hybrid"],
        typer.Option(
            help="Semantic and hybrid send queries to the selected provider (OpenAI by default, charges apply; oMLX when configured)."
        ),
    ] = "keyword",
) -> None:
    """Read a UTF-8 query from stdin. Keyword search stays offline."""
    from .embeddings import Settings as EmbeddingSettings
    from .index import Collection, SearchError
    from .search import MAX_QUERY_BYTES
    from .search import search as rank

    try:
        corpus, directory = _index_paths(version, keyword=mode == "keyword")
        query = sys.stdin.buffer.read(MAX_QUERY_BYTES + 1).decode()
        result = asyncio.run(
            rank(
                Collection.read(corpus, directory, profile=EmbeddingSettings.read()),
                query,
                limit,
                mode,
            )
        )
    except UnicodeDecodeError:
        typer.echo("Expected UTF-8 input.", err=True)
        raise typer.Exit(1) from None
    except (CatalogError, SearchError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(result.model_dump_json(indent=2))


@app.command()
def classify(
    live: Annotated[
        bool,
        typer.Option(
            "--live",
            help="Send the report to the selected provider for embedding and reasoning (OpenAI by default, charges apply; oMLX when configured).",
        ),
    ] = False,
    version: str = RELEASE.version,
) -> None:
    """Classify one JSON report from stdin (description and optional context)."""
    if not live:
        from .provider import Provider

        try:
            destination = Provider().destination
        except ValidationError:
            raise typer.BadParameter("Check the inference provider settings.") from None
        raise typer.BadParameter(
            f"Classification sends data to {destination}. Pass --live to consent."
        )
    from .classification import ClassificationError, Report
    from .classifier import Classifier
    from .embeddings import Settings as EmbeddingSettings
    from .index import Collection, SearchError

    envelope_limit = 32 * 1024
    raw = sys.stdin.buffer.read(envelope_limit + 1)
    try:
        if len(raw) > envelope_limit:
            raise ValueError
        report = Report.model_validate_json(raw)
    except ValueError:
        typer.echo(
            "Invalid report. Supply JSON with a description and optional context (4,096 UTF-8 bytes combined).",
            err=True,
        )
        raise typer.Exit(1) from None
    try:
        corpus, directory = _index_paths(version)
        collection = Collection.read(
            corpus,
            directory,
            require_vectors=True,
            profile=EmbeddingSettings.read(),
        )
        result = asyncio.run(Classifier(collection).classify(report))
    except CatalogError, SearchError:
        typer.echo("Cannot verify the catalog and hybrid index.", err=True)
        raise typer.Exit(1) from None
    except ClassificationError as exc:
        typer.echo(f"Classification failed: {exc.code}.", err=True)
        raise typer.Exit(1) from None
    typer.echo(result.model_dump_json(indent=2))


@evaluation.command()
def check(dataset: Path = Path("evaluations/v1")) -> None:
    """Validate cases and report review eligibility against the local CWE catalog."""
    root = _catalog_root(RELEASE.version)
    try:
        report = check_dataset(dataset, load_catalog(root / RELEASE.version))
    except (CatalogError, DatasetError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(json.dumps(report, indent=2))


@evaluation.command()
def retrieval(
    dataset: Path = Path("evaluations/v1"),
    live: Annotated[
        bool,
        typer.Option(
            "--live",
            help="Send reviewed development inputs and controls to OpenAI for embedding.",
        ),
    ] = False,
) -> None:
    """Preview a development-only retrieval comparison. No reasoning calls."""
    from .index import SearchError
    from .retrieval_eval import evaluate

    try:
        corpus, directory = _index_paths(RELEASE.version)
        report = asyncio.run(evaluate(dataset, corpus, directory, live))
    except (CatalogError, SearchError, DatasetError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(json.dumps(report, indent=2))
    if live and not report["complete"]:
        typer.echo("Incomplete comparison. See the failure counts.", err=True)
        raise typer.Exit(1)


@evaluation.command(
    "grounded",
    help="Preview classification with retrieval. --live sends reports and catalog evidence to OpenAI.",
)
@evaluation.command(
    "baseline",
    help="Preview direct classification without retrieval. --live sends reports to OpenAI.",
)
def collect_predictions(
    ctx: typer.Context,
    split: Split = "development",
    repetitions: Annotated[int, typer.Option(min=1, max=100)] = 1,
    dataset: Path = Path("evaluations/v1"),
    live: Annotated[
        bool,
        typer.Option("--live", help="Send reviewed cases to OpenAI and incur charges."),
    ] = False,
    output: Annotated[
        Path | None, typer.Option(help="New JSON run file, required with --live.")
    ] = None,
) -> None:
    from .classification_eval import collect
    from .index import SearchError

    try:
        hybrid = None
        if ctx.info_name == "grounded":
            corpus, directory = _index_paths(RELEASE.version)
            hybrid = (corpus, directory)
            records = corpus.catalog
        else:
            records = load_catalog(_catalog_root(RELEASE.version) / RELEASE.version)
        report = asyncio.run(
            collect(dataset, records, split, repetitions, live, output, hybrid)
        )
    except (CatalogError, DatasetError, SearchError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps(report, indent=2))
    if live and report["stop_reason"] != "complete":
        typer.echo("Collection stopped early. Saved a partial run.", err=True)
        raise typer.Exit(1)


@evaluation.command()
def score(
    run: Path,
    compare: Path | None = None,
    dataset: Path = Path("evaluations/v1"),
) -> None:
    """Score a saved JSON run, optionally pairing direct and grounded predictions."""
    root = _catalog_root(RELEASE.version)
    try:
        report = score_runs(
            dataset,
            load_catalog(root / RELEASE.version),
            Run.read(run),
            Run.read(compare) if compare else None,
        )
    except (CatalogError, DatasetError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(json.dumps(report, indent=2))
    if report["integrity_passed"] is False:
        typer.echo("Invalid final grounded mapping.", err=True)
        raise typer.Exit(1)
