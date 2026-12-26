# cwe-mcp

`cwe-mcp` aims to help security engineers and automated review tools classify
reported vulnerabilities using MITRE's Common Weakness Enumeration (CWE).

**Current status:** the CLI displays help and the installed package version.
Catalog lookup, classification and the MCP server are not available yet.

## Install from source

On macOS or Linux, install a [current version of uv](https://docs.astral.sh/uv/getting-started/installation/)
with stable Python 3.15 support. Then run:

```sh
git clone https://github.com/st3fan/cwe-mcp.git
cd cwe-mcp
uv python install 3.15
uv sync --locked
uv run cwe-mcp --help
uv run cwe-mcp --version
```

## Configuration and privacy

The CLI needs no credentials or settings. Help and version run locally and send
no data to OpenAI or other services. Installation downloads Python and packages
as needed. Runtime configuration will use environment variables only, with no
application configuration file.

## Contributor checks

Run these from the repository root with Python 3.15. GitHub Actions runs the
same checks on Linux and macOS. The tests use no external services.

```sh
uv lock --check
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run mypy src tests
uv run pytest
uv build
```

To check the wheel in an isolated environment after a clean build:

```sh
uvx --isolated --python 3.15 --from dist/*.whl cwe-mcp --version
```

## License

The project code uses the [Apache License 2.0](LICENSE). Third-party software
retains its own licenses. MITRE's [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html)
apply separately to CWE content. This package does not yet include the catalog.
