# Technology

## Runtime and application boundaries

- Use Python 3.15 or newer. Support development on macOS and deployment on Linux.
- Type all code. Use Pydantic v2 for structured data, tool inputs and outputs, and Pydantic Settings for environment validation. Prefer small, explicit functions and asynchronous network I/O.
- Keep retrieval, classification and validation independent of the interfaces. FastMCP handlers, the Typer CLI and the optional web page call the same engine. This lets tests and evaluations exercise classification without an MCP client.

## Packaging and deployment

- Distribute one Docker image through GitHub Container Registry. Support `docker run` and Docker Compose with a persistent index volume. Both providers support one-command Compose startup without a setup job. Opt-in oMLX deployments use an operator-managed inference server.
- Read runtime settings and secrets exclusively from environment variables. Do not read application configuration files, commit secrets or bake credentials into images.
- Keep sessions stateless. Do not persist submissions or classification histories. The server may reuse validated results in bounded, process-local memory keyed by report digest. Isolate anonymous results from MCP and discard caches with the loaded catalog. Use ordinary files for catalog data and indexes. Avoid databases, vector stores, brokers, distributed queues and Kubernetes.

## Access and privacy

- Support local stdio under the launching user's permissions and Streamable HTTP through FastMCP. Require a configured bearer token on every HTTP MCP request, including local requests. Refuse to serve HTTP MCP without a token. Do not offer OAuth or anonymous MCP access. Validate HTTP origins and require HTTPS for remote access, with TLS termination handled by the deployment.
- Disable both the public page and its submission handler by default. Expose them only when an operator explicitly enables the web interface through an environment variable. This opt-in allows anonymous classification without granting access to MCP tools or exposing server credentials.
- Serve a single HTML page using Starlette, Jinja2, CSS and minimal JavaScript. Call the engine on the server. Avoid a separate frontend build or general-purpose REST API.
- Bound request sizes, concurrency and model usage. Apply configurable in-memory rate limits to anonymous submissions. Warn visitors against submitting confidential information and disclose what goes to the selected provider for embedding and reasoning.
- Treat submissions, retrieved content and model output as untrusted data. Keep data separate from instructions and give the model no unnecessary tools or system access. Exclude descriptions, source code, prompts and credentials from logs and telemetry by default.

## Catalog and retrieval

- Use [MITRE's versioned CWE XML](https://cwe.mitre.org/data/downloads.html) as the source of truth. Parse XML defensively with the Python standard library. Preserve mapping guidance, taxonomy relationships and the context needed to distinguish weaknesses. Include MITRE's copyright designation and [license](https://cwe.mitre.org/about/termsofuse.html) with distributed copies.
- Ship the verified versioned catalog and a reproducible keyword index read-only in the image. Never download the catalog at startup. Automatically build missing embeddings from public catalog rows with the configured provider at server startup, without a switch; retain explicit manual CLI builds with `--live`. Bound build requests and time separately, serialize builds and publish verified indexes atomically. Under the same lock, persist an attempt before any automatic provider call, including enabled model checks. Failed or interrupted attempts block further automatic calls until manual recovery. Reuse matching indexes offline, including on read-only volumes; fail before calls if required writes cannot be persisted. Never build on a health check or request. Use JSON or JSON Lines for records and metadata, and NumPy arrays without pickle for vectors.
- Record the source, catalog version, artifact format, embedding model and vector dimensions. Reject incompatible artifacts. Changing the embedding model requires a matching index, even if dimensions are unchanged. Do not configure a separate embedding revision; use a new model ID or manually reset the index when weights change behind an ID. Retain the oMLX reference-vector check.
- Combine BM25 keyword search via `bm25s`, semantic retrieval and deterministic taxonomy traversal. Use exhaustive NumPy vector similarity: the catalog is small enough to avoid a separate indexing service.

## Model integration and classification integrity

- Use Pydantic AI for reasoning, structured outputs and validation and the official OpenAI Python SDK for embeddings. Use one provider for both APIs: OpenAI by default or an explicitly selected oMLX server, directly or through oMLX Gateway. Use Responses and embeddings only, without redirects or fallback. Never host models or require a GPU in CWE-MCP.
- Configure reasoning and embedding models independently. When startup model checks are enabled, persist success per model pair so unchanged warm restarts stay offline. A reasoning-model change does not rebuild embeddings. Make timeouts, retries and request limits configurable. Do not use runtime pricing tables, dates, USD ceilings, reservations or spending checks on either provider; operators control monetary limits at the provider. Keep provider-specific payloads outside the engine and use Pydantic AI's provider abstractions rather than a custom model framework.
- Validate recommendations deterministically against the retrieved entries and MITRE's mapping guidance. Never return invented identifiers. Reject deprecated or prohibited mappings and cite the authoritative entries and catalog version.
- Prefer the most specific supported underlying weakness over its consequences. Explain recommendations, distinguish alternatives from coexisting weaknesses and abstain when evidence is insufficient. Do not treat model scores as calibrated probabilities.

## Development and evaluation

- Use a standard `src/` Python package with CLI entry points, `pyproject.toml` and a committed `uv` lockfile. Use Ruff for linting and formatting, strict mypy for type checking, pytest for tests and GitHub Actions for CI.
- Run ordinary tests without OpenAI credentials or live API calls. Require explicit opt-in for live integrations and model evaluations.
- Keep evaluation-only pricing, budgets and historical result formats separate from runtime configuration; they do not impose deployment spending limits.
- Evaluate the engine separately from software tests using versioned cases with independently reviewed expected mappings. Track top-1 accuracy, top-3 and top-5 recall, mean reciprocal rank, invalid mappings, inappropriate abstraction levels, abstention, latency and token use.
